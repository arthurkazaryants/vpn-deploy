#!/usr/bin/env python3
"""Bounded mixed DNS load and silent RU upstream loss/recovery.
PoC only. Requires existing accepted config and launcher. Run as root.
No changes to production or host firewall; no image pulls.
"""
import concurrent.futures as cf
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess as sp
import sys
import time
from pathlib import Path

DIR = Path("/opt/xray-relay-test/mosdns")
PORT = 10554

def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def run(*args, timeout=60):
    return sp.check_output(args, text=True, timeout=timeout).strip()

def inspect(name, fmt):
    return run("docker", "inspect", "-f", fmt, name)

def nsid(path):
    st = os.stat(path)
    return st.st_dev, st.st_ino

def exact(sock, n):
    b = b""
    while len(b) < n:
        chunk = sock.recv(n-len(b))
        if not chunk:
            raise OSError("unexpected EOF")
        b += chunk
    return b

def query(spec):
    domain, tcp, expected, limit = spec
    qid = secrets.randbits(16)
    wire = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\0"
    question = wire + struct.pack("!HH", 1, 1)
    req = struct.pack("!6H", qid, 256, 1, 0, 0, 0) + question
    start = time.monotonic()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
            s.settimeout(limit)
            s.connect(("127.0.0.1", PORT))
            if tcp:
                s.sendall(struct.pack("!H", len(req)) + req)
                reply = exact(s, struct.unpack("!H", exact(s, 2))[0])
            else:
                s.send(req)
                reply = s.recv(65535)
        rid, flags, qd, an, _, _ = struct.unpack_from("!6H", reply)
        rc = flags & 15
        elapsed = time.monotonic()-start
        require(rid == qid and flags & 0x8000, "invalid DNS ID/QR")
        require(rc == expected and (an > 0 if rc == 0 else an == 0),
                f"unexpected RCODE={rc}, AN={an}")
        if rc == 0:
            require(qd == 1 and reply[12:12+len(question)] == question, "question mismatch")
        require(elapsed <= limit, "elapsed exceeds bound")
        return {"domain":domain, "transport":"TCP" if tcp else "UDP",
                "rcode":rc, "answers":an, "ms":round(elapsed*1000), "ok":True}
    except Exception as e:
        return {"domain":domain, "transport":"TCP" if tcp else "UDP",
                "ms":round((time.monotonic()-start)*1000), "ok":False,
                "error":f"{type(e).__name__}: {e}"}

def batch(phase):
    if phase == "load":
        # 8 rounds of both policy classes over both transports; max 4 in flight.
        cases = [(d,t,0,12) for _ in range(8) for d in ("example.org","example.com") for t in (False,True)]
    elif phase == "fault":
        cases = [("example.org",False,2,20),("example.com",False,0,12),
                 ("example.org",True,2,20),("example.com",True,0,12)]
    elif phase == "recovery":
        cases = [(d,t,0,12) for _ in range(2) for d in ("example.org","example.com") for t in (False,True)]
    else:
        raise RuntimeError("unknown phase")
    started = time.monotonic()
    with cf.ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(query, cases))
    print(json.dumps({"phase":phase,"elapsed_ms":round((time.monotonic()-started)*1000),
                      "results":results}))

def main():
    os.umask(0o077)
    require(os.geteuid() == 0, "root required")
    for binary in ("docker","nft","nsenter"):
        require(shutil.which(binary), f"missing {binary}")
    for file in ("image.lock","config.yaml","ru-domains.txt","relay-poc.json","start-mosdns.sh"):
        require((DIR/file).is_file(), f"missing {file}")
    image = (DIR/"image.lock").read_text().strip()
    require(re.fullmatch(r"sha256:[0-9a-f]{64}",image), "expected local image ID")
    require(run("docker","image","inspect","-f","{{.Id}}",image)==image,"image mismatch")
    prod_id = inspect("xray","{{.Id}}")
    prod_pid = inspect("xray","{{.State.Pid}}")
    require(int(prod_pid)>1 and inspect("xray","{{.State.Running}}")=="true","production not running")
    prod_ns = nsid(f"/proc/{prod_pid}/ns/net")
    xray = inspect("xray","{{.Config.Image}}")
    suffix = secrets.token_hex(5)
    relay,dns = "xray-load-"+suffix,"mosdns-load-"+suffix
    rid=mid=nsfd=None
    print("UTC:",time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),"image:",image,flush=True)
    try:
        rid=run("docker","create","--pull=never","--name",relay,
                "--restart=no","--label","mosdns.poc=true","--user","65532:65532",
                "--cap-drop","ALL","--security-opt","no-new-privileges:true","--read-only",
                "--memory","128m","--pids-limit","100","--log-driver","local",
                "--log-opt","max-size=5m","--log-opt","max-file=2",
                "--mount",f"type=bind,src={DIR/'relay-poc.json'},dst=/etc/xray/relay.json,readonly",
                xray,"run","-config","/etc/xray/relay.json")
        run("docker","start",rid)
        pid=inspect(rid,"{{.State.Pid}}")
        require(int(pid)>1,"relay not running")
        nsfd=os.open(f"/proc/{pid}/ns/net",os.O_RDONLY)
        ns=f"/proc/{os.getpid()}/fd/{nsfd}"
        identity=nsid(ns)
        require(identity not in (prod_ns,nsid("/proc/self/ns/net")),"unsafe namespace")
        def enter(*args,timeout=60):
            return run("nsenter","--net="+ns,*args,timeout=timeout)
        print(run(str(DIR/"start-mosdns.sh"),relay,dns,str(DIR/"config.yaml")),flush=True)
        mid=inspect(dns,"{{.Id}}")
        mpid=inspect(mid,"{{.State.Pid}}")
        require(int(mpid)>1,"Mosdns not running")
        def check():
            for cid,p in ((rid,pid),(mid,mpid)):
                require(inspect(cid,"{{.State.Running}}")=="true" and
                        inspect(cid,"{{.State.Pid}}")==p and nsid(f"/proc/{p}/ns/net")==identity,
                        "container restarted, stopped or changed namespace")
                require(inspect(cid,"{{.State.OOMKilled}}")=="false","OOM killed")
            require(inspect(mid,"{{.Image}}")==image,"image changed")
        def metrics():
            print(run("docker","stats","--no-stream","--format",
                      "{{.Name}} mem={{.MemUsage}} cpu={{.CPUPerc}} pids={{.PIDs}}",rid,mid),flush=True)
            for label,p in (("Mosdns",mpid),("relay",pid)):
                lines=Path(f"/proc/{p}/cgroup").read_text().splitlines()
                v2=next((l.split(":",2)[2] for l in lines if l.startswith("0::")),None)
                if v2 is not None:
                    cg=Path("/sys/fs/cgroup")/v2.lstrip("/")
                    for key in ("memory.current","memory.peak","memory.max","memory.events","pids.current"):
                        f=cg/key
                        if f.is_file():
                            value=f.read_text().strip()
                            print(f"{label} {key}: {value.replace(chr(10),'; ')}",flush=True)
                            if key=="memory.events":
                                counts=dict(x.split() for x in value.splitlines())
                                require(int(counts.get("oom",0))==0 and int(counts.get("oom_kill",0))==0,
                                        f"{label} cgroup OOM event")
        def guard():
            obj=json.loads(enter("nft","-j","list","table","inet","mosdns_poc"))
            counts={}
            for item in obj["nftables"]:
                rule=item.get("rule",{})
                if "comment" in rule:
                    cs=[e["counter"]["packets"] for e in rule["expr"] if "counter" in e]
                    require(len(cs)==1 and rule["comment"] not in counts,"ambiguous guard")
                    counts[rule["comment"]]=cs[0]
            require({"ru-doh","nl-socks","embedded-resolver","deny-other-v4-v6"}<=counts.keys(),"guard missing")
            return counts
        def phase(name,timeout):
            check()
            data=json.loads(enter("python3",str(Path(__file__).resolve()),"--batch",name,timeout=timeout))
            for result in data["results"]:
                print(json.dumps(result,sort_keys=True),flush=True)
            ok=[r for r in data["results"] if r["ok"]]
            print(f"{name}: {len(ok)}/{len(data['results'])} PASS; elapsed={data['elapsed_ms']} ms; max latency={max(r['ms'] for r in data['results'])} ms",flush=True)
            check()
            metrics()
            require(len(ok)==len(data["results"]),f"{name} did not meet DNS criteria")
        time.sleep(2)
        check()
        before=guard()
        metrics()
        phase("load",120)
        # Additional filter runs after the existing UID guard; silent DROP, not REJECT.
        # Entire table belongs only to the fresh PoC namespace.
        rules="""table inet mosdns_timeout {
 chain output {
  type filter hook output priority 0; policy accept;
  meta skuid 65531 ip daddr { 77.88.8.8, 77.88.8.1 } tcp dport 443 counter drop
 }
}"""
        sp.run(["nsenter","--net="+ns,"nft","-c","-f","-"],input=rules,text=True,check=True,timeout=10)
        sp.run(["nsenter","--net="+ns,"nft","-f","-"],input=rules,text=True,check=True,timeout=10)
        print("=== SILENT RU UPSTREAM DROP ===",flush=True)
        fault_error=None
        try:
            phase("fault",45)
        except Exception as e:
            fault_error=e
            print(f"Fault phase not PASS: {e}",flush=True)
        finally:
            try:
                obj=json.loads(enter("nft","-j","list","table","inet","mosdns_timeout"))
                drops=[e["counter"]["packets"] for item in obj["nftables"]
                       for e in item.get("rule",{}).get("expr",[]) if "counter" in e]
                print("Injected DROP counter:",drops,flush=True)
                require(len(drops)==1 and drops[0]>0,"fault did not affect packets")
            finally:
                enter("nft","delete","table","inet","mosdns_timeout")
        print("=== RECOVERY WITHOUT RESTART ===",flush=True)
        phase("recovery",60)
        if fault_error:
            raise fault_error
        after=guard()
        delta={k:after[k]-before[k] for k in before}
        print("Guard deltas:",json.dumps(delta,sort_keys=True),flush=True)
        require(delta["ru-doh"]>0 and delta["nl-socks"]>0,"missing expected paths")
        require(delta["embedded-resolver"]==0 and delta["deny-other-v4-v6"]==0,"unexpected forbidden egress")
        check()
    finally:
        if nsfd is not None:
            os.close(nsfd)
        errors=[]
        for cid in (mid,rid):
            if cid:
                try:
                    run("docker","rm","-f",cid)
                except Exception:
                    errors.append("container cleanup failed")
        require(not errors,"; ".join(errors))
        require(inspect("xray","{{.Id}}")==prod_id and inspect("xray","{{.State.Pid}}")==prod_pid
                and inspect("xray","{{.State.Running}}")=="true","production Xray changed")
        print("Production Xray same container/PID, running; PoC cleaned.",flush=True)
    print("=== BOUNDED LOAD / TIMEOUT RECOVERY PASS (tested scope) ===",flush=True)

if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="--batch":
            batch(sys.argv[2])
        else:
            require(len(sys.argv)==1,"unexpected arguments")
            main()
    except Exception as exc:
        print(f"LOAD / TIMEOUT NOT PASS: {exc}",file=sys.stderr)
        sys.exit(1)
