"""Encrypted configuration backup and recovery; no code is loaded from backups."""
import fcntl
import importlib.machinery
import importlib.util
import json
import os
import re
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit, urlunsplit

LIMIT = 16 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def gpg(data, decrypt=False):
    require(len(data) <= LIMIT, "backup exceeds size limit")
    args = ["gpg", "--no-options", "--no-symkey-cache", "--status-fd", "2", "--output", "-"]
    args += ["--decrypt"] if decrypt else ["--symmetric", "--cipher-algo", "AES256"]
    env = os.environ.copy()
    if not env.get("GPG_TTY"):
        try:
            env["GPG_TTY"] = os.ttyname(2)
        except OSError:
            pass
    p = subprocess.run(args, input=data, capture_output=True, env=env, timeout=300)
    require(p.returncode == 0, "GPG operation failed; check pinentry/password")
    if decrypt:
        status = p.stderr.splitlines()
        require(b"[GNUPG:] GOODMDC" in status and b"[GNUPG:] DECRYPTION_OKAY" in status,
                "backup integrity verification failed")
    require(0 < len(p.stdout) <= LIMIT, "invalid backup output size")
    return p.stdout


def location(path, repo, root):
    p = Path(path).absolute()
    require(not p.is_symlink(), "backup path must not be a symlink")
    p = p.resolve()
    require(not any(p.is_relative_to(x.resolve()) for x in (repo, root, root.with_name("xray-test"))),
            "backup must be outside Git and the VPN installation")
    return p


def save(path, data):
    require(not path.exists(), "backup file already exists; refusing overwrite")
    st = path.parent.stat()
    require(st.st_uid == 0 and not st.st_mode & 0o022, "backup directory must be root-owned and not writable by others")
    fd, tmp = tempfile.mkstemp(prefix=".vpn-backup-", dir=path.parent)
    tmp = Path(tmp)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.link(tmp, path)  # Atomic no-overwrite publication.
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        tmp.unlink(missing_ok=True)


def read(path):
    st = path.stat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077,
            "backup must be root-owned, regular, mode 0600 or stricter")
    require(0 < st.st_size <= LIMIT, "invalid backup size")
    return json.loads(gpg(path.read_bytes(), decrypt=True))


def layout(root):
    base = root / ".mosdns-deploy"
    if (base / "production.json").is_file():
        configs = [p for p in (base / "xray-config/vless.json", base / "xray.json") if p.is_file()]
        require(len(configs) == 1, "missing or ambiguous Gateway config")
        return root, configs[0], "gateway"
    options = [(p, p / "config/vless.json") for p in (root, root.with_name("xray-test"))]
    found = [(p, cfg, "standalone") for p, cfg in options if cfg.is_file()]
    require(len(found) == 1, "missing or ambiguous Standalone layout")
    return found[0]


def validate(d, installer, payload):
    require(isinstance(payload, dict) and payload.get("format") == 1 and
            payload.get("role") in ("standalone", "gateway") and payload.get("xray") == d.XRAY,
            "unsupported backup format, role or Xray pin")
    gateway = payload["role"] == "gateway"
    require(payload.get("mosdns") == (d.PIN if gateway else None), "Mosdns pin mismatch")
    cfg = payload["config"]
    installer.base_config(cfg)
    uri = urlsplit(payload["template"])
    require(uri.scheme == "vless" and uri.hostname and uri.port and uri.username and not uri.password,
            "invalid client template")
    domains = payload["domains"]
    require(isinstance(domains, list) and all(isinstance(v, str) for v in domains), "invalid domain policy")
    tags = {o.get("tag"): o.get("protocol") for o in cfg["outbounds"]}
    if gateway:
        actual = d.domain_policy(v for r in cfg["routing"]["rules"]
                                 if r.get("outboundTag") == "direct" for v in r.get("domain", []))
        require(actual == d.domain_policy(domains) and {"domain:ru", "domain:xn--p1ai"} <= actual,
                "Gateway domain policy mismatch")
        require(tags.get("nl-relay") == "vless" and tags.get("dns-to-mosdns") == "freedom"
                and cfg["outbounds"][0].get("protocol") == "blackhole"
                and any(i.get("tag") == "dns-socks" and i.get("listen") == "127.0.0.1"
                        and i.get("port") == 10891 for i in cfg["inbounds"]), "unexpected Gateway config")
    else:
        require(not domains and tags == {"direct": "freedom", "blocked": "blackhole"},
                "unexpected Standalone config")
    return payload


def snapshot(d, installer, template_path=None):
    root, config, role = layout(d.ROOT)
    with open(root / ".vpn-user.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        template = installer.private_file(template_path or root / "client-uri.txt").strip()
        first = config.read_bytes()
        domains = []
        if role == "gateway":
            require(d.digest(d.BASE / "mosdns.json") ==
                    "015c68206151f03db545300aa653533ea25e09c1b64e5c5ebad7584fd7c02d4d",
                    "unexpected static Mosdns config")
            domains = (d.BASE / "ru-domains.txt").read_text().splitlines()
        require(first == config.read_bytes(), "config changed during backup; retry")
        result = {"format": 1, "created": datetime.now(timezone.utc).isoformat(),
                  "role": role, "xray": d.XRAY, "mosdns": d.PIN if role == "gateway" else None,
                  "config": json.loads(first), "template": template, "domains": domains}
        return validate(d, installer, result)


def client_host(template, host):
    if host is None:
        return template
    require(len(host) <= 253 and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                                    for label in host.split(".")), "invalid client hostname or IPv4")
    uri = urlsplit(template)
    return urlunsplit(uri._replace(netloc=f"{uri.username}@{host}:{uri.port}"))


def load_module(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def execute(d, installer, args):
    require(os.geteuid() == 0, "root required")
    path = location(args.file, installer.REPO, d.ROOT)
    if args.command == "backup":
        require(not path.exists(), "backup file already exists; refusing overwrite")
        data = snapshot(d, installer, args.client_template)
        encrypted = gpg(json.dumps(data).encode())
        save(path, encrypted)
        print("Encrypted persistent-state backup created. Copy to independent protected storage; keep password separately.")
        return
    if args.command == "restore":
        require(args.confirm_restore, "restore requires --confirm-restore")
    else:
        require(args.confirm_rollback, "rollback requires --confirm-rollback")
    payload = validate(d, installer, read(path))
    if args.command == "restore":
        print("Restoring snapshot identity and clients; revocations after backup are not known. Use the latest trusted backup.", flush=True)
        payload["template"] = client_host(payload["template"], args.client_host)
        install_args = SimpleNamespace(role=payload["role"], bind_address=args.bind_address,
                                       port=urlsplit(payload["template"]).port)
        installer.install(d, install_args, payload=payload)
        print("If endpoint changed, update existing client/relay profiles; verify external clients.")
    else:
        require(payload["role"] == "gateway", "domain rollback requires a Gateway backup")
        require((d.BASE / "xray-config/vless.json").is_file(), "Gateway toolkit layout required")
        supervisor = load_module("installed_supervisor", d.BASE / "deploy.py")
        domain = load_module("domain_operations", installer.REPO / "tools/vpn-domain")
        old_in = next(i for i in payload["config"]["inbounds"] if i.get("tag") == "vless-in")
        domain.execute(supervisor, "rollback", payload["domains"], identity=old_in["streamSettings"])
