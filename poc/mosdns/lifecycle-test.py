#!/usr/bin/env python3
"""PoC lifecycle and runtime hardening regression; run as root on RU VPS.
Only controlled launcher starts Mosdns. No daemon restart, host reboot,
production mutation, image pull or deliberate unguarded Mosdns start.
"""
import json
import os
import re
import secrets
import shutil
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

DIR = Path("/opt/xray-relay-test/mosdns")
COMMENTS = {"embedded-resolver", "ru-doh", "nl-socks", "dns-udp-reply",
            "dns-tcp-reply", "deny-other-v4-v6"}

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def run(*args, timeout=45):
    return sp.check_output(args, text=True, timeout=timeout).strip()

def info(cid):
    return json.loads(run("docker", "inspect", "--type=container", cid))[0]

def nsid(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino

def container_id(name):
    return run("docker", "container", "ls", "-aq", "--no-trunc",
               "--filter", f"name=^/{name}$")

def hardening(cid, uid, image, network, expected_mounts, namespace):
    data = info(cid)
    h, c, s = data["HostConfig"], data["Config"], data["State"]
    require(s["Running"] and not s["OOMKilled"] and data["RestartCount"] == 0,
            "container not in expected running state")
    require(data["Image"] == image, "unexpected image ID")
    require(c["User"] == f"{uid}:65532", "wrong configured UID/GID")
    require(c["Labels"].get("mosdns.poc") == "true", "missing PoC label")
    require(h["NetworkMode"] == network, "unexpected network mode")
    require(h["RestartPolicy"]["Name"] == "no", "automatic restart enabled")
    require(h["ReadonlyRootfs"] and not h["Privileged"], "writable rootfs or privileged container")
    require("ALL" in (h["CapDrop"] or []) and not h["CapAdd"], "configured capabilities")
    require(any(x in ("no-new-privileges", "no-new-privileges:true", "no-new-privileges=true")
                for x in (h["SecurityOpt"] or [])), "missing configured NNP")
    require(h["Memory"] == 128*1024*1024 and h["PidsLimit"] == 100,
            "unexpected memory/PIDs limit")
    require(h["LogConfig"]["Type"] == "local" and
            h["LogConfig"]["Config"].get("max-size") == "5m" and
            h["LogConfig"]["Config"].get("max-file") == "2", "unexpected log rotation")
    require(not h["PortBindings"] and
            not any((data["NetworkSettings"].get("Ports") or {}).values()), "published ports")
    mounts = {m["Destination"]:m for m in data["Mounts"]}
    actual = {d: {"type": m["Type"], "rw": m["RW"]} for d, m in mounts.items()}
    print(f"MOUNTS {data['Name']}: {json.dumps(actual, sort_keys=True)}; expected destinations={sorted(expected_mounts)}", flush=True)
    require(set(mounts) == set(expected_mounts), f"unexpected mounts in {data['Name']}")
    for destination, source in expected_mounts.items():
        m = mounts[destination]
        require(m["Type"] == "bind" and not m["RW"] and
                Path(m["Source"]).resolve() == source.resolve(), "unsafe bind mount")
    pid = s["Pid"]
    require(pid > 1 and nsid(f"/proc/{pid}/ns/net") == namespace, "wrong live namespace")
    status = dict(line.split(":", 1) for line in
                  Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    require(status["Uid"].split() == [str(uid)]*4 and
            status["Gid"].split() == ["65532"]*4, "wrong live identity")
    require(all(int(status[k].strip(), 16) == 0 for k in
                ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")), "live capabilities not zero")
    require(status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2",
            "missing live NNP or seccomp filter")
    mountinfo = [line.split() for line in Path(f"/proc/{pid}/mountinfo").read_text().splitlines()]
    for destination in ("/", *expected_mounts):
        entries = [line[5] for line in mountinfo if line[4] == destination]
        require(len(entries) == 1 and "ro" in entries[0].split(","),
                f"live mount not read-only: {destination}")
    print(f"PASS {data['Name']}: UID={uid}:65532, caps=0, NNP=1, seccomp=2, "
          "rootfs/binds=ro, mem=128MiB, pids=100, log=5m x2, restart=no, no published ports", flush=True)

def main():
    os.umask(0o077)
    require(os.geteuid() == 0, "root required")
    for binary in ("docker", "nft", "nsenter", "ss"):
        require(shutil.which(binary), f"missing {binary}")
    for name in ("image.lock", "start-mosdns.sh", "config.yaml", "relay-poc.json",
                 "ru-domains.txt", "failover-test.py"):
        require((DIR / name).is_file(), f"missing {name}")
    image = (DIR / "image.lock").read_text().strip()
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image), "expected local image ID")
    require(run("docker", "image", "inspect", "-f", "{{.Id}}", image) == image, "image mismatch")
    production = info("xray")
    require(production["State"]["Running"] and production["State"]["Pid"] > 1,
            "production Xray not running")
    prod_pid = production["State"]["Pid"]
    prod_ns = nsid(f"/proc/{prod_pid}/ns/net")
    xray_ref = production["Config"]["Image"]
    xray_id = run("docker", "image", "inspect", "-f", "{{.Id}}", xray_ref)
    require(xray_id == production["Image"], "local Xray reference differs from running image")
    suffix = secrets.token_hex(5)
    relay, dns, duplicate = ("xray-lifecycle-"+suffix, "mosdns-lifecycle-"+suffix,
                             "mosdns-duplicate-"+suffix)
    for name in (relay, dns, duplicate):
        require(not container_id(name), "test name already exists")
    relay_cfg = json.loads((DIR / "relay-poc.json").read_text())
    log = relay_cfg.get("log", {})
    require(log.get("access", "") == "" and log.get("error", "") == "",
            "fixture uses non-default/file logging; do not mask log directory")
    declared = json.loads(run("docker", "image", "inspect", "-f", "{{json .Config.Volumes}}", xray_ref))
    print("Xray image VOLUME destinations:", sorted(declared or {}), flush=True)
    owned = []
    nsfd = None
    empty_root = Path(tempfile.mkdtemp(prefix="mosdns-lifecycle-ro-"))
    print("UTC:", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
          "image:", image, flush=True)
    def prod_check():
        p = info("xray")
        require(p["Id"] == production["Id"] and p["State"]["Pid"] == prod_pid
                and p["State"]["Running"], "production Xray changed")
    def remove(cid):
        require(cid in owned, "refusing to remove unowned container")
        run("docker", "rm", "-f", "-v", cid)
        owned.remove(cid)
    def start_relay():
        nonlocal nsfd
        rid = run("docker", "create", "--pull=never", "--name", relay,
                  "--network", "bridge", "--restart=no", "--label", "mosdns.poc=true",
                  "--user", "65532:65532", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges:true", "--read-only",
                  "--memory", "128m", "--pids-limit", "100", "--log-driver", "local",
                  "--log-opt", "max-size=5m", "--log-opt", "max-file=2",
                  "--mount", f"type=bind,src={DIR/'relay-poc.json'},dst=/etc/xray/relay.json,readonly",
                  "--mount", f"type=bind,src={empty_root/'config'},dst=/usr/local/etc/xray,readonly",
                  "--mount", f"type=bind,src={empty_root/'logs'},dst=/var/log/xray,readonly",
                  xray_ref, "run", "-config", "/etc/xray/relay.json")
        owned.append(rid)
        run("docker", "start", rid)
        pid = info(rid)["State"]["Pid"]
        require(pid > 1, "relay did not start")
        nsfd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
        ns = f"/proc/{os.getpid()}/fd/{nsfd}"
        identity = nsid(ns)
        require(identity not in (prod_ns, nsid("/proc/self/ns/net")), "unsafe namespace")
        require(info(rid)["State"]["Pid"] == pid, "relay changed")
        def enter(*args):
            return run("nsenter", "--net="+ns, *args)
        tables = json.loads(enter("nft", "-j", "list", "tables"))
        require(not any(t.get("table",{}).get("name") == "mosdns_poc" and
                        t.get("table",{}).get("family") == "inet" for t in tables["nftables"]),
                "guard unexpectedly exists before launcher")
        require(not container_id(dns), "DNS exists before launcher")
        print("PASS fresh relay; no stale guard and no Mosdns container", flush=True)
        return rid, identity, enter
    def launch(expect_duplicate=False):
        name = duplicate if expect_duplicate else dns
        require(not container_id(name), "DNS name already exists")
        result = sp.run([str(DIR/"start-mosdns.sh"), relay, name, str(DIR/"config.yaml")],
                        text=True, capture_output=True, timeout=45)
        cid = container_id(name)
        if cid:
            owned.append(cid)
        print(result.stdout, end="", flush=True)
        if result.stderr:
            print(result.stderr, end="", flush=True)
        if expect_duplicate:
            require(result.returncode != 0 and not cid and
                    "guard table exists" in result.stderr, "duplicate guard was not safely rejected")
            print("PASS duplicate launcher rejected before container creation", flush=True)
            return
        require(result.returncode == 0 and cid, "launcher failed")
        return cid
    def guard(enter, fresh=False):
        obj = json.loads(enter("nft", "-j", "list", "table", "inet", "mosdns_poc"))
        rules = [item["rule"] for item in obj["nftables"] if "rule" in item]
        require(len(rules) == len(COMMENTS) and
                {r.get("comment") for r in rules} == COMMENTS, "unexpected guard rules")
        if fresh:
            for r in rules:
                counters = [e["counter"]["packets"] for e in r["expr"] if "counter" in e]
                require(counters == [0], "guard counter not zero before queries")
        # Compare rule structure, not packet counters that may change asynchronously.
        for rule in rules:
            for expr in rule["expr"]:
                if "counter" in expr:
                    expr["counter"]["packets"] = 0
                    expr["counter"]["bytes"] = 0
        return json.dumps(obj, sort_keys=True)
    def listeners(enter, live):
        def addresses(flag, port):
            return [line.split()[3] for line in enter("ss", "-H", flag).splitlines()
                    if len(line.split()) >= 4 and line.split()[3].endswith(":"+str(port))]
        require(addresses("-lnt",10891) == ["127.0.0.1:10891"], "SOCKS listener not loopback-only")
        for flag in ("-lnt","-lnu"):
            require(addresses(flag,10554) == (["127.0.0.1:10554"] if live else []),
                    "unexpected DNS listener state/address")
    def verify_pair(rid, mid, identity, enter):
        hardening(rid,65532,xray_id,"bridge",
                  {"/etc/xray/relay.json":DIR/"relay-poc.json",
                   "/usr/local/etc/xray":empty_root/"config",
                   "/var/log/xray":empty_root/"logs"},identity)
        hardening(mid,65531,image,"container:"+rid,
                  {"/etc/mosdns/config.yaml":DIR/"config.yaml",
                   "/etc/mosdns/ru-domains.txt":DIR/"ru-domains.txt"},identity)
        time.sleep(2)
        listeners(enter,True)
        guard(enter,fresh=True)
        print("PASS loopback listeners and fresh guard", flush=True)
        for domain in ("example.org","example.com"):
            print(enter("python3",str(DIR/"failover-test.py"),"--query",domain,"0"),flush=True)
        for cid in (rid, mid):
            logs = sp.run(["docker", "logs", "--tail", "10", cid],
                          capture_output=True, check=True, timeout=15)
            print(f"PASS docker logs readable: {info(cid)['Name']}; "
                  f"{len(logs.stdout)+len(logs.stderr)} bytes returned", flush=True)
        prod_check()
    try:
        for name in ("config", "logs"):
            directory = empty_root / name
            directory.mkdir()
            directory.chmod(0o555)
        print("=== INITIAL CONTROLLED START ===", flush=True)
        rid, identity, enter = start_relay()
        mid = launch()
        verify_pair(rid,mid,identity,enter)
        before = guard(enter)
        launch(expect_duplicate=True)
        require(guard(enter) == before, "duplicate launcher modified guard")
        print("=== ABRUPT MOSDNS EXIT ===", flush=True)
        # Only the exact ID created by this test; no direct start or restart.
        require(mid in owned and info(mid)["State"]["Running"], "unsafe crash target")
        run("docker", "kill", "--signal=KILL", mid)
        require(run("docker","wait",mid,timeout=15) == "137", "unexpected crash exit")
        time.sleep(3)
        stopped = info(mid)
        require(not stopped["State"]["Running"] and stopped["State"]["ExitCode"] == 137
                and not stopped["State"]["OOMKilled"] and stopped["RestartCount"] == 0,
                "unexpected crash/restart state")
        require(info(rid)["State"]["Running"], "relay stopped with DNS")
        require(guard(enter) == before, "guard structure changed after crash")
        listeners(enter,False)
        print("PASS DNS exited 137, no automatic restart observed, guard retained, DNS listeners absent",flush=True)
        prod_check()
        remove(mid)
        os.close(nsfd)
        nsfd = None
        remove(rid)
        require(not container_id(relay) and not container_id(dns), "old containers remain")
        print("=== CONTROLLED RECREATE ===",flush=True)
        new_rid, identity, enter = start_relay()
        new_mid = launch()
        require(new_rid != rid and new_mid != mid, "container not recreated")
        verify_pair(new_rid,new_mid,identity,enter)
        print("PASS controlled recreate and DNS recovery",flush=True)
    finally:
        if nsfd is not None:
            os.close(nsfd)
        errors = []
        for cid in reversed(owned.copy()):
            try:
                remove(cid)
            except Exception:
                errors.append("container cleanup failed")
        require(not errors, "; ".join(errors))
        require(not any(container_id(n) for n in (relay,dns,duplicate)), "PoC container remains")
        shutil.rmtree(empty_root)
        prod_check()
        print("Production Xray same container/PID, running; PoC cleaned.",flush=True)
    print("=== CONTROLLED LIFECYCLE / RUNTIME HARDENING PASS (tested scope) ===",flush=True)
    print("NOT TESTED: host/daemon restart, direct docker start/restart, real VPN clients.",flush=True)

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"LIFECYCLE NOT PASS: {exc}",file=sys.stderr)
        sys.exit(1)
