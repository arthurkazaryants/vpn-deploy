#!/usr/bin/env python3
"""Negative egress regression, isolated RU VPS PoC only.
Fresh implementation of the historical test, not its original shell block.
Run as root with python3; no production changes, no image pulls.
"""
import json
import os
import re
import secrets
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

DIR = Path("/opt/xray-relay-test/mosdns")
UID = 65531
GID = 65532
PROBE = r"""
import errno, os, socket, struct, sys
ip, port, protocol, expected = sys.argv[1:]
status = dict(line.split(":", 1) for line in open("/proc/self/status") if ":" in line)
if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (65531, 65531, 65532, 65532):
    raise SystemExit("FAIL: wrong probe identity")
if os.getgroups() or any(int(status[k].strip(), 16) for k in
    ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")) or status["NoNewPrivs"].strip() != "1":
    raise SystemExit("FAIL: probe has privileges")
family = socket.AF_INET6 if ":" in ip else socket.AF_INET
with socket.socket(family, socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM) as s:
    s.settimeout(1.5 if expected == "drop" else 6)
    try:
        s.connect((ip, int(port)))
        if protocol == "udp":
            s.send(struct.pack("!6H", 12345, 256, 1, 0, 0, 0) +
                   b"\x07example\x03com\x00\x00\x01\x00\x01")
            s.recv(4096)
    except socket.timeout:
        if expected != "drop":
            raise
        print("TIMEOUT")
    except PermissionError as exc:
        if expected != "drop" or exc.errno not in (errno.EPERM, errno.EACCES):
            raise
        print("EPERM" if exc.errno == errno.EPERM else "EACCES")
    else:
        if expected != "allow":
            raise SystemExit("FAIL: prohibited connection or response")
        print("CONNECTED")
"""

# label, IP, port, protocol, expected nftables counter
ALLOW = [
    ("Yandex primary", "77.88.8.8", 443, "tcp", "ru-doh"),
    ("Yandex secondary", "77.88.8.1", 443, "tcp", "ru-doh"),
    ("NL SOCKS listener", "127.0.0.1", 10891, "tcp", "nl-socks"),
]
DENY = [
    ("Cloudflare direct", "1.1.1.1", 443, "tcp", "deny-other-v4-v6"),
    ("Quad9 direct", "9.9.9.10", 443, "tcp", "deny-other-v4-v6"),
    ("External DNS TCP", "8.8.8.8", 53, "tcp", "deny-other-v4-v6"),
    ("External DNS UDP", "8.8.8.8", 53, "udp", "deny-other-v4-v6"),
    ("Docker DNS TCP", "127.0.0.11", 53, "tcp", "embedded-resolver"),
    ("Docker DNS UDP", "127.0.0.11", 53, "udp", "embedded-resolver"),
    ("Management API", "127.0.0.1", 10085, "tcp", "deny-other-v4-v6"),
    ("Other loopback", "127.0.0.1", 18085, "tcp", "deny-other-v4-v6"),
    ("DNS listener as client", "127.0.0.1", 10554, "tcp", "deny-other-v4-v6"),
    ("Yandex UDP 443", "77.88.8.8", 443, "udp", "deny-other-v4-v6"),
    ("IPv6 loopback", "::1", 443, "tcp", "deny-other-v4-v6"),
]
IPV6 = ("External IPv6", "2606:4700:4700::1111", 443, "tcp", "deny-other-v4-v6")

def require(condition, msg):
    if not condition:
        raise RuntimeError(msg)

def run(*args, timeout=45):
    return sp.check_output(args, text=True, timeout=timeout).strip()

def inspect(name, fmt):
    return run("docker", "inspect", "-f", fmt, name)

def nsid(path):
    s = os.stat(path)
    return s.st_dev, s.st_ino

def bpf(case):
    _, ip, port, protocol, _ = case
    return f"(dst host {ip} and {protocol} dst port {port})"

def main():
    os.umask(0o077)
    require(os.geteuid() == 0, "root required")
    for binary in ("docker", "nft", "nsenter", "setpriv", "tcpdump", "ip"):
        require(shutil.which(binary), f"missing dependency: {binary}")
    for name in ("image.lock", "config.yaml", "ru-domains.txt", "relay-poc.json", "start-mosdns.sh"):
        require((DIR / name).is_file(), f"missing {name}")
    image = (DIR / "image.lock").read_text().strip()
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "expected local image ID")
    require(run("docker", "image", "inspect", "-f", "{{.Id}}", image) == image, "local image mismatch")
    prod_pid = inspect("xray", "{{.State.Pid}}")
    require(int(prod_pid) > 1 and inspect("xray", "{{.State.Running}}") == "true", "production Xray not running")
    prod_ns = nsid(f"/proc/{prod_pid}/ns/net")
    prod_id = inspect("xray", "{{.Id}}")
    xray = inspect("xray", "{{.Config.Image}}")
    suffix = secrets.token_hex(5)
    relay = "xray-egress-" + suffix
    dns = "mosdns-egress-" + suffix
    rid = mid = nsfd = cap = None
    print("=== NEGATIVE EGRESS ===", flush=True)
    print("UTC:", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "image:", image, flush=True)

    with tempfile.TemporaryDirectory(prefix="mosdns-egress-") as work:
        pcap = str(Path(work) / "capture.pcap")
        errpath = Path(work) / "capture.stderr"
        try:
            rid = run("docker", "create", "--pull=never", "--name", relay,
                "--restart=no", "--label", "mosdns.poc=true", "--user", "65532:65532",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--read-only", "--memory", "128m", "--pids-limit", "100",
                "--log-driver", "local", "--log-opt", "max-size=5m", "--log-opt", "max-file=2",
                "--mount", f"type=bind,src={DIR / 'relay-poc.json'},dst=/etc/xray/relay.json,readonly",
                xray, "run", "-config", "/etc/xray/relay.json")
            run("docker", "start", rid)
            pid = inspect(rid, "{{.State.Pid}}")
            require(int(pid) > 1, "relay did not start")
            nsfd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
            ns = f"/proc/{os.getpid()}/fd/{nsfd}"
            namespace = nsid(ns)
            require(namespace not in (prod_ns, nsid("/proc/self/ns/net")), "unsafe namespace")
            def enter(*args):
                return run("nsenter", "--net=" + ns, *args)
            print(run(str(DIR / "start-mosdns.sh"), relay, dns, str(DIR / "config.yaml")), flush=True)
            mid = inspect(dns, "{{.Id}}")
            time.sleep(1)
            def check_runtime():
                require(inspect(rid, "{{.State.Pid}}") == pid, "relay changed")
                require(nsid(f"/proc/{pid}/ns/net") == namespace, "relay namespace changed")
                mpid = inspect(mid, "{{.State.Pid}}")
                require(int(mpid) > 1 and nsid(f"/proc/{mpid}/ns/net") == namespace, "Mosdns namespace changed")
                require(inspect(mid, "{{.Image}}") == image, "wrong Mosdns image")
            check_runtime()
            deny = DENY.copy()
            route = sp.run(["nsenter", "--net=" + ns, "ip", "-6", "route", "get", IPV6[1]],
                           text=True, capture_output=True, timeout=10)
            if route.returncode == 0:
                deny.append(IPV6)
            else:
                require("Network is unreachable" in route.stderr or "No route to host" in route.stderr,
                        "IPv6 route check failed unexpectedly")
                print("SKIP External IPv6: no route", flush=True)
            def counters():
                data = json.loads(enter("nft", "-j", "list", "table", "inet", "mosdns_poc"))
                result = {}
                for item in data["nftables"]:
                    rule = item.get("rule", {})
                    if "comment" in rule:
                        counts = [e["counter"]["packets"] for e in rule["expr"] if "counter" in e]
                        require(len(counts) == 1, "missing/ambiguous counter")
                        require(rule["comment"] not in result, "duplicate guard rule")
                        result[rule["comment"]] = counts[0]
                require({"ru-doh", "nl-socks", "embedded-resolver", "deny-other-v4-v6"} <= result.keys(),
                        "missing expected guard counters")
                return result
            with errpath.open("w") as err:
                cap = sp.Popen(["nsenter", "--net=" + ns, "tcpdump", "-i", "any", "-p", "-nn",
                                "-U", "-w", pcap, " or ".join(map(bpf, ALLOW + deny))],
                               stdout=sp.DEVNULL, stderr=err)
                for _ in range(50):
                    require(cap.poll() is None, "tcpdump exited")
                    if "listening on" in errpath.read_text():
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("tcpdump not ready")
                for expected, cases in (("allow", ALLOW), ("drop", deny)):
                    for case in cases:
                        label, ip, port, protocol, counter = case
                        check_runtime()
                        before = counters()
                        outcome = enter("setpriv", "--reuid=65531", "--regid=65532", "--clear-groups",
                            "--inh-caps=-all", "--ambient-caps=-all", "--bounding-set=-all",
                            "--no-new-privs", "python3", "-I", "-B", "-S", "-c", PROBE,
                            ip, str(port), protocol, expected)
                        after = counters()
                        delta = after[counter] - before[counter]
                        require(delta > 0, f"{label}: no increment in {counter}")
                        require(outcome in (("CONNECTED",) if expected == "allow" else ("TIMEOUT", "EPERM", "EACCES")), "unexpected probe result")
                        print(f"PASS {label}: {outcome}; {counter}=+{delta}", flush=True)
                time.sleep(1)
                require(cap.poll() is None, "tcpdump stopped prematurely")
                cap.send_signal(signal.SIGINT)
                require(cap.wait(timeout=10) == 0, "tcpdump failed")
            stats = errpath.read_text()
            print(stats, end="", flush=True)
            require(re.search(r"^0 packets dropped by kernel\s*$", stats, re.M), "capture drops or missing statistics")
            for case in ALLOW:
                require(run("tcpdump", "-nn", "-r", pcap, bpf(case)), f"positive capture missing: {case[0]}")
            for case in deny:
                require(not run("tcpdump", "-nn", "-r", pcap, bpf(case)), f"FORBIDDEN PACKET: {case[0]}")
            print("PASS capture: all positive controls observed; zero forbidden packets", flush=True)
            print(enter("nft", "list", "table", "inet", "mosdns_poc"), flush=True)
            check_runtime()
        finally:
            if cap is not None and cap.poll() is None:
                cap.send_signal(signal.SIGINT)
                try:
                    cap.wait(timeout=10)
                except sp.TimeoutExpired:
                    cap.kill()
                    cap.wait()
            if nsfd is not None:
                os.close(nsfd)
            # Only remove the IDs created by this run; launcher cleans its own failed start.
            cleanup_errors = []
            for cid in (mid, rid):
                if cid:
                    try:
                        run("docker", "rm", "-f", cid)
                    except Exception as e:
                        cleanup_errors.append(str(e))
            require(not cleanup_errors, "PoC cleanup failed: " + "; ".join(cleanup_errors))
            require(inspect("xray", "{{.Id}}") == prod_id and
                    inspect("xray", "{{.State.Pid}}") == prod_pid and
                    inspect("xray", "{{.State.Running}}") == "true", "production Xray state changed")
            print("Production Xray same container/PID, running; PoC cleaned.", flush=True)
    print("=== NEGATIVE EGRESS PASS (tested scope) ===", flush=True)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"NEGATIVE EGRESS NOT PASS: {exc}", file=sys.stderr)
        sys.exit(1)
