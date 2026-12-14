#!/usr/bin/env python3
"""Dedicated RU/NL DNS path isolation, existing RU VPS PoC only.
New regression routine, not the historical pasted shell block.
No production changes; no image pulls. Run as root.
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
RU = "((dst host 77.88.8.8 or dst host 77.88.8.1) and tcp dst port 443)"
SOCKS = "(dst host 127.0.0.1 and tcp dst port 10891)"
DIRECT = "(((dst host 1.1.1.1 or dst host 9.9.9.10) and (tcp or udp) and dst port 443) or ((tcp or udp) and dst port 53) or dst host 127.0.0.11)"

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def run(*args, timeout=45):
    return sp.check_output(args, text=True, timeout=timeout).strip()

def inspect(name, fmt):
    return run("docker", "inspect", "-f", fmt, name)

def nsid(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino

def scenario(label, domain, ru, fallback, base, image, xray, prod):
    print("\n=== " + label + " ===", flush=True)
    suffix = secrets.token_hex(5)
    relay, dns = "xray-isolation-" + suffix, "mosdns-isolation-" + suffix
    rid = mid = nsfd = cap = None
    with tempfile.TemporaryDirectory(prefix="mosdns-isolation-", dir=DIR) as work:
        work = Path(work)
        cfg = json.loads(json.dumps(base))
        if fallback:
            cfg["routing"]["rules"].insert(0, {
                "type": "field", "inboundTag": ["dns-socks"],
                "ip": ["1.1.1.1/32"], "port": "443",
                "outboundTag": "blocked"})
        # The existing relay policy is preserved except for this isolated fault.
        config = work / "relay.json"
        config.write_text(json.dumps(cfg))
        os.chown(config, 0, 65532)
        os.chmod(config, 0o640)
        pcap, errpath = str(work / "capture.pcap"), work / "capture.stderr"
        try:
            rid = run("docker", "create", "--pull=never", "--name", relay,
                "--restart=no", "--label", "mosdns.poc=true", "--user", "65532:65532",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--read-only", "--memory", "128m", "--pids-limit", "100",
                "--log-driver", "local", "--log-opt", "max-size=5m", "--log-opt", "max-file=2",
                "--mount", f"type=bind,src={config},dst=/etc/xray/relay.json,readonly",
                xray, "run", "-config", "/etc/xray/relay.json")
            run("docker", "start", rid)
            pid = inspect(rid, "{{.State.Pid}}")
            require(int(pid) > 1, "relay did not start")
            nsfd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
            ns = f"/proc/{os.getpid()}/fd/{nsfd}"
            identity = nsid(ns)
            require(identity not in (nsid("/proc/self/ns/net"), prod[2]), "unsafe namespace")
            def enter(*args):
                return run("nsenter", "--net=" + ns, *args)
            print(run(str(DIR / "start-mosdns.sh"), relay, dns, str(DIR / "config.yaml")), flush=True)
            mid = inspect(dns, "{{.Id}}")
            def check_runtime():
                require(inspect(rid, "{{.State.Pid}}") == pid and
                        nsid(f"/proc/{pid}/ns/net") == identity, "relay changed")
                mpid = inspect(mid, "{{.State.Pid}}")
                require(int(mpid) > 1 and nsid(f"/proc/{mpid}/ns/net") == identity,
                        "Mosdns namespace changed")
                require(inspect(mid, "{{.Image}}") == image, "wrong image")
            def counters():
                obj = json.loads(enter("nft", "-j", "list", "table", "inet", "mosdns_poc"))
                result = {}
                for item in obj["nftables"]:
                    rule = item.get("rule", {})
                    if "comment" in rule:
                        cs = [e["counter"]["packets"] for e in rule["expr"] if "counter" in e]
                        require(len(cs) == 1 and rule["comment"] not in result, "ambiguous counter")
                        result[rule["comment"]] = cs[0]
                require({"ru-doh", "nl-socks", "embedded-resolver", "deny-other-v4-v6"} <= result.keys(),
                        "guard counters missing")
                return result
            time.sleep(2)
            check_runtime()
            before = counters()
            for tag in ("ru-doh", "nl-socks", "embedded-resolver", "deny-other-v4-v6"):
                require(before[tag] == 0, f"non-fresh counter: {tag}")
            with errpath.open("w") as err:
                cap = sp.Popen(["nsenter", "--net=" + ns, "tcpdump", "-i", "any", "-p", "-nn",
                                "-U", "-w", pcap, f"{RU} or {SOCKS} or {DIRECT}"],
                               stdout=sp.DEVNULL, stderr=err)
                for _ in range(50):
                    require(cap.poll() is None, "capture exited")
                    if "listening on" in errpath.read_text():
                        break
                    time.sleep(0.1)
                else:
                    raise RuntimeError("capture not ready")
                # Reuse the already accepted DNS wire-query routine, not full failover suite.
                print(enter("python3", str(DIR / "failover-test.py"), "--query", domain, "0"), flush=True)
                time.sleep(1)
                require(cap.poll() is None, "capture stopped prematurely")
                cap.send_signal(signal.SIGINT)
                require(cap.wait(timeout=10) == 0, "capture failed")
            stats = errpath.read_text()
            print(stats, end="", flush=True)
            require(re.search(r"^0 packets dropped by kernel\s*$", stats, re.M), "capture loss or missing stats")
            after = counters()
            delta = {k: after[k] - before[k] for k in before}
            print("Guard deltas:", json.dumps(delta, sort_keys=True), flush=True)
            expected, forbidden = ("ru-doh", "nl-socks") if ru else ("nl-socks", "ru-doh")
            require(delta[expected] > 0 and delta[forbidden] == 0, "cross-path counter violation")
            require(delta["embedded-resolver"] == 0 and delta["deny-other-v4-v6"] == 0,
                    "unexpected attempted forbidden egress")
            def packets(expr):
                out = run("tcpdump", "-nn", "-r", pcap, expr)
                return len(out.splitlines()) if out else 0
            counts = {"RU": packets(RU), "SOCKS": packets(SOCKS), "direct": packets(DIRECT)}
            print("Captured packets:", json.dumps(counts), flush=True)
            require(counts["RU" if ru else "SOCKS"] > 0, "missing positive path in capture")
            require(counts["SOCKS" if ru else "RU"] == 0 and counts["direct"] == 0,
                    "forbidden packet captured")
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
            errors = []
            for cid in (mid, rid):
                if cid:
                    try:
                        run("docker", "rm", "-f", cid)
                    except Exception:
                        errors.append("container cleanup failed")
            require(not errors, "; ".join(errors))
            require(inspect("xray", "{{.Id}}") == prod[0] and
                    inspect("xray", "{{.State.Pid}}") == prod[1] and
                    inspect("xray", "{{.State.Running}}") == "true", "production Xray changed")
            print("Production Xray same container/PID, running; PoC cleaned.", flush=True)
    print("PASS " + label, flush=True)

def main():
    os.umask(0o077)
    require(os.geteuid() == 0, "root required")
    for binary in ("docker", "nft", "nsenter", "tcpdump"):
        require(shutil.which(binary), f"missing dependency: {binary}")
    for name in ("image.lock", "config.yaml", "ru-domains.txt", "relay-poc.json",
                 "start-mosdns.sh", "failover-test.py"):
        require((DIR / name).is_file(), f"missing {name}")
    image = (DIR / "image.lock").read_text().strip()
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "expected local image ID")
    require(run("docker", "image", "inspect", "-f", "{{.Id}}", image) == image, "image mismatch")
    pid = inspect("xray", "{{.State.Pid}}")
    require(int(pid) > 1 and inspect("xray", "{{.State.Running}}") == "true", "production not running")
    prod = (inspect("xray", "{{.Id}}"), pid, nsid(f"/proc/{pid}/ns/net"))
    xray = inspect("xray", "{{.Config.Image}}")
    base = json.loads((DIR / "relay-poc.json").read_text())
    # Verify the expected constrained PoC relay, rather than silently accepting a different policy.
    require(len(base["inbounds"]) == 1 and base["inbounds"][0]["tag"] == "dns-socks"
            and base["inbounds"][0]["listen"] == "127.0.0.1"
            and base["inbounds"][0]["port"] == 10891, "unexpected relay inbound")
    require([(o["tag"], o["protocol"]) for o in base["outbounds"]] ==
            [("blocked", "blackhole"), ("nl-relay", "vless")], "unexpected relay outbounds")
    require(base["routing"]["rules"] == [{
        "type": "field", "inboundTag": ["dns-socks"], "ip": ["1.1.1.1/32", "9.9.9.10/32"],
        "port": "443", "network": "tcp", "outboundTag": "nl-relay"}], "unexpected relay routing")
    print("UTC:", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "image:", image, flush=True)
    scenario("RU exception", "example.org", True, False, base, image, xray, prod)
    scenario("Global normal", "example.com", False, False, base, image, xray, prod)
    scenario("Global Cloudflare blocked (Quad9 only allowed)", "example.com", False, True, base, image, xray, prod)
    print("=== RU/NL ISOLATION PASS (tested scope) ===", flush=True)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"RU/NL ISOLATION NOT PASS: {exc}", file=sys.stderr)
        sys.exit(1)
