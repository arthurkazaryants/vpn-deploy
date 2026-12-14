"""Fresh identities only; recovery preserves saved keys and clients."""
import re
import secrets
import uuid
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

TARGET = "www.googletagmanager.com"
KEY = r"[A-Za-z0-9_-]{43}"
NAME = r"[a-z0-9][a-z0-9._-]{0,63}"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def host_name(host):
    require(host and len(host) <= 253 and all(re.fullmatch(
        r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", p)
        for p in host.split(".")), "invalid endpoint hostname or IPv4")
    return host


def keypair(text):
    fields = {}
    for line in text.splitlines():
        label, sep, value = line.partition(":")
        if sep and label.strip() in ("PrivateKey", "Password (PublicKey)", "PublicKey"):
            name = "private" if label.strip() == "PrivateKey" else "public"
            require(name not in fields, "ambiguous Xray x25519 output")
            fields[name] = value.strip()
    require(set(fields) == {"private", "public"} and all(re.fullmatch(KEY, v)
            for v in fields.values()) and fields["private"] != fields["public"],
            "unexpected Xray x25519 output")
    return fields["private"], fields["public"]


def relay_outbound(text):
    try:
        u = urlsplit(text.strip())
        q = parse_qs(u.query, keep_blank_values=True, strict_parsing=True)
        allowed = {"encryption", "security", "type", "sni", "fp", "pbk", "sid", "path", "mode"}
        require(u.scheme == "vless" and u.username and not u.password and u.port
                and not u.path and set(q) <= allowed and all(len(v) == 1 for v in q.values()),
                "unsupported relay URI")
        params = {k: v[0] for k, v in q.items()}
        require(params.get("security") == "reality" and params.get("type") == "xhttp"
                and params.get("encryption", "none") == "none"
                and params.get("mode", "auto") == "auto"
                and params.get("fp", "chrome") == "chrome"
                and re.fullmatch(KEY, params.get("pbk", ""))
                and re.fullmatch(r"[0-9a-fA-F]{16}", params.get("sid", ""))
                and params.get("path", "/").startswith("/"), "unsupported relay URI parameters")
        host, sni = host_name(u.hostname), host_name(params.get("sni"))
        return {"tag": "nl-relay", "protocol": "vless",
                "settings": {"address": host, "port": u.port, "id": str(uuid.UUID(u.username)), "encryption": "none"},
                "streamSettings": {"network": "xhttp", "security": "reality",
                    "realitySettings": {"serverName": sni, "fingerprint": "chrome",
                        "password": params["pbk"], "shortId": params["sid"]},
                    "xhttpSettings": {"path": params.get("path", "/"), "mode": "auto"}}}
    except (ValueError, KeyError, RuntimeError):
        raise RuntimeError("invalid or unsupported relay URI; use toolkit-generated XHTTP/REALITY profile") from None


def generate(d, role, host, port, name, relay=None):
    require(role in ("standalone", "gateway") and (relay is not None) == (role == "gateway"),
            "Gateway requires relay profile; Standalone must not have one")
    host_name(host)
    require(re.fullmatch(NAME, name), "invalid initial client name")
    require(1 <= port <= 65535, "invalid published port")
    outbound = relay_outbound(relay) if relay is not None else None
    private, public = keypair(d.out("docker", "run", "--rm", "--pull=never", "--network", "none",
        "--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--read-only", d.XRAY, "x25519"))
    sid = secrets.token_hex(8)
    client = str(uuid.uuid4())
    direct = {"tag": "direct", "protocol": "freedom"}
    blocked = {"tag": "blocked", "protocol": "blackhole"}
    rules = [
        {"type": "field", "inboundTag": ["vless-in"], "port": "10085", "outboundTag": "blocked"},
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"}]
    outbounds = [direct, blocked]
    strategy = "IPIfNonMatch"
    if outbound:
        outbounds = [blocked, direct, outbound]
        strategy = "IPOnDemand"
        rules += [
            {"type": "field", "inboundTag": ["vless-in"], "domain": ["domain:ru", "domain:xn--p1ai", "domain:рф"], "outboundTag": "direct"},
            {"type": "field", "inboundTag": ["vless-in"], "network": "tcp,udp", "outboundTag": "nl-relay"}]
    config = {"log": {"loglevel": "warning", "access": "none"},
        "api": {"tag": "management-api", "listen": "127.0.0.1:10085", "services": ["HandlerService"]},
        "inbounds": [{"tag": "vless-in", "listen": "0.0.0.0", "port": 8443, "protocol": "vless",
            "settings": {"clients": [{"id": client, "email": name}], "decryption": "none"},
            "streamSettings": {"network": "xhttp", "security": "reality",
                "xhttpSettings": {"path": "/", "mode": "auto"},
                "realitySettings": {"show": False, "target": TARGET + ":443", "xver": 0,
                    "serverNames": [TARGET], "privateKey": private, "shortIds": [sid]}},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}}],
        "outbounds": outbounds, "routing": {"domainStrategy": strategy, "rules": rules}}
    query = urlencode({"encryption": "none", "security": "reality", "sni": TARGET, "fp": "chrome",
                       "pbk": public, "sid": sid, "type": "xhttp", "path": "/", "mode": "auto"})
    template = urlunsplit(("vless", f"{client}@{host}:{port}", "", query, name))
    return config, template
