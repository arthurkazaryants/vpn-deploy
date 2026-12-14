#!/usr/bin/env python3
"""RU VPN deployment candidate. Root only. No credentials printed or committed.
prepare: create private candidate, test with transient systemd unit, no production change.
apply: explicit maintenance window only, with prepared candidate and rollback.
rollback: restore original Compose deployment (original files never edited).
Internal supervise/cleanup: systemd only, restart both containers as one unit.
"""
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess as sp
import sys
import time
from pathlib import Path

ROOT = Path("/opt/xray")
POC = Path("/opt/xray-relay-test/mosdns")
BASE = ROOT / ".mosdns-deploy"
UNIT = "ru-vpn-mosdns.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
TEST_UNIT = "ru-vpn-mosdns-candidate.service"
PIN = "sha256:e649f541891ad8ec763552d5264f6f57154ab1cfe2791844589bfb23c6b11d3b"
XRAY = "ghcr.io/xtls/xray-core@sha256:ceabeac03a89d991d2a247361825c1d1d2e9c91cd5dc010f298c7dc0c2f325c9"
LABEL = "personal.vpn.managed"
RULES = """table inet mosdns_poc {
 chain output {
 type filter hook output priority -150; policy accept;
 meta skuid 65531 ip daddr 127.0.0.11 counter drop comment "embedded-resolver"
 meta skuid 65531 ip daddr { 77.88.8.8, 77.88.8.1 } tcp dport 443 counter accept comment "ru-doh"
 meta skuid 65531 oifname "lo" ip daddr 127.0.0.1 tcp dport 10891 counter accept comment "nl-socks"
 meta skuid 65531 oifname "lo" ip daddr 127.0.0.1 ct direction reply ct state established udp sport 10554 counter accept comment "dns-udp-reply"
 meta skuid 65531 oifname "lo" ip daddr 127.0.0.1 ct direction reply ct state established tcp sport 10554 counter accept comment "dns-tcp-reply"
 meta skuid 65531 counter drop comment "deny-other-v4-v6"
 }
}"""
COMMENTS = {"embedded-resolver","ru-doh","nl-socks","dns-udp-reply",
            "dns-tcp-reply","deny-other-v4-v6"}

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def run(*args, timeout=45, data=None, check=True):
    p = sp.run(args, input=data, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode:
        # Never print Docker/Compose output: may contain private configuration.
        raise RuntimeError(f"{args[0]} {args[1]} exited {p.returncode}")
    return p

def out(*args, **kwargs):
    return run(*args, **kwargs).stdout.strip()

def load(path):
    return json.loads(path.read_text())

def write(path, value, mode=0o600, gid=0):
    path.write_text(value if isinstance(value,str) else json.dumps(value,indent=2)+"\n")
    os.chown(path,0,gid)
    path.chmod(mode)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def inspect(name):
    return json.loads(out("docker","inspect","--type=container",name))[0]

def lookup(name):
    return out("docker","container","ls","-aq","--no-trunc","--filter",f"name=^/{name}$")

def nsid(pid):
    st=os.stat(f"/proc/{pid}/ns/net")
    return st.st_dev,st.st_ino

def compose(file,*args,timeout=90):
    return run("docker","compose","--project-directory",str(ROOT),"-f",str(file),
               *args,timeout=timeout)

def managed(name,mode):
    cid=lookup(name)
    if not cid:
        return None
    d=inspect(cid)
    require(d["Config"]["Labels"].get(LABEL)==mode, f"unmanaged container: {name}")
    return d

def names(mode):
    require(mode in ("candidate","production"),"invalid mode")
    return ("xray-mosdns-candidate","mosdns-candidate") if mode=="candidate" else ("xray","mosdns")

def cleanup(mode):
    for name in reversed(names(mode)):
        d=managed(name,mode)
        if d:
            run("docker","rm","-f","-v",d["Id"])

def original_baseline():
    m=load(BASE/"manifest.json")
    for path,sha in m["original"].items():
        require(digest(Path(path))==sha,"original configuration changed; stop and review")
    for path,sha in m["backup"].items():
        require(digest(Path(path))==sha,"rollback backup changed")
    return m

def baseline():
    m=original_baseline()
    for path,sha in m["candidate"].items():
        require(digest(Path(path))==sha,"candidate changed; prepare again")
    return m

def unit_text():
    return f"""[Unit]
Description=RU VPN Xray and Mosdns controlled lifecycle
BindsTo=docker.service
After=docker.service
PartOf=docker.service
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=notify
NotifyAccess=all
ExecStart=/usr/bin/python3 {BASE}/deploy.py supervise production
ExecStopPost=/usr/bin/python3 {BASE}/deploy.py cleanup production
Restart=on-failure
RestartSec=3
TimeoutStartSec=120
TimeoutStopSec=45
# Let the supervisor finish Docker commands and clean up before killing the cgroup.
KillMode=mixed

[Install]
WantedBy=multi-user.target docker.service
"""

def notify(*args):
    run("systemd-notify",*args)

def dns_worker(domain,port,transport):
    qid=int.from_bytes(os.urandom(2),"big")
    question=b"".join(bytes([len(x)])+x.encode("ascii") for x in domain.split("."))+b"\0"+struct.pack("!HH",1,1)
    q=struct.pack("!6H",qid,256,1,0,0,0)+question
    tcp=transport=="tcp"
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(10)
        s.connect(("127.0.0.1",port))
        def read(n):
            b=b""
            while len(b)<n:
                x=s.recv(n-len(b))
                require(bool(x),"DNS EOF")
                b+=x
            return b
        if tcp:
            s.sendall(struct.pack("!H",len(q))+q)
            r=read(struct.unpack("!H",read(2))[0])
        else:
            s.send(q)
            r=s.recv(65535)
    rid,flags,qd,an,_,_=struct.unpack("!6H",r[:12])
    require(rid==qid and flags&0x8000 and flags&15==0 and qd==1 and an>0
            and r[12:12+len(question)]==question,"unexpected DNS response")

def gateway_config(cfg):
    tags={o.get("tag"):o.get("protocol") for o in cfg["outbounds"]}
    require(cfg["outbounds"][0].get("protocol")=="blackhole" and
            tags.get("blocked")=="blackhole" and tags.get("direct")=="freedom"
            and tags.get("nl-relay")=="vless","unexpected routing baseline")
    require(not {"dns-to-mosdns","dns-socks"} & set(tags) and
            not any(i.get("tag")=="dns-socks" for i in cfg["inbounds"]) and
            any(i.get("tag")=="vless-in" for i in cfg["inbounds"]),"DNS already integrated or inbound missing")
    rules=cfg["routing"]["rules"]
    require(not any(r.get("outboundTag")=="dns-to-mosdns" for r in rules),"existing DNS rules")
    require(cfg.get("log",{}).get("access","") in ("","none") and
            cfg.get("log",{}).get("error","") in ("","none"),"file logging configured")
    domains=set()
    for r in rules:
        if r.get("outboundTag")=="direct":
            for d in r.get("domain",[]):
                # DNS wire names use ASCII A-labels. The observed Xray policy
                # contains both spellings of the Russian IDN TLD; deduplicate
                # only that known equivalent, not arbitrary matcher semantics.
                if d == "domain:рф":
                    d = "domain:xn--p1ai"
                require(isinstance(d,str) and re.fullmatch(r"domain:[a-zA-Z0-9.-]+",d),
                        "unsupported direct domain matcher; review DNS policy")
                domains.add(d.lower())
    require({"domain:ru","domain:xn--p1ai"} <= domains,
            "required direct suffixes missing from Gateway input")
    require("domain:example.org" not in domains,"PoC exception in production routing; review")
    pos=next(i for i,r in enumerate(rules) if r.get("outboundTag") in ("direct","nl-relay"))
    cfg["inbounds"].append({"tag":"dns-socks","listen":"127.0.0.1","port":10891,
                            "protocol":"socks","settings":{"auth":"noauth","udp":False}})
    cfg["outbounds"].append({"tag":"dns-to-mosdns","protocol":"freedom",
                            "settings":{"redirect":"127.0.0.1:10554","finalRules":[
                            {"action":"allow","ip":["127.0.0.1/32"],"port":"10554","network":"tcp,udp"}]}})
    rules.insert(pos,{"type":"field","inboundTag":["vless-in"],"port":"53",
                      "network":"tcp,udp","outboundTag":"dns-to-mosdns"})
    rules[0:0]=[{"type":"field","inboundTag":["dns-socks"],"ip":["1.1.1.1/32","9.9.9.10/32"],
                 "port":"443","network":"tcp","outboundTag":"nl-relay"},
                {"type":"field","inboundTag":["dns-socks"],"outboundTag":"blocked"}]
    return cfg,domains

def prepare():
    require(not BASE.exists(),"staging already exists; do not overwrite; inspect existing package")
    require(not UNIT_PATH.exists(),"production unit already exists")
    require(run("docker","network","inspect","ru-vpn-mosdns-candidate_default",check=False).returncode!=0,
            "candidate network already exists; review before reuse")
    require(not lookup("mosdns") and not lookup(names("candidate")[0])
            and not lookup(names("candidate")[1]),"container name collision")
    prod=inspect("xray")
    require(prod["State"]["Running"] and prod["Config"]["Image"]==XRAY,"unexpected production baseline")
    require(prod["HostConfig"]["RestartPolicy"]["Name"]=="unless-stopped","production restart policy changed")
    require(out("docker","image","inspect","-f","{{.Id}}",XRAY)==prod["Image"],"Xray pin unavailable")
    require(out("docker","image","inspect","-f","{{.Id}}",PIN)==PIN,"Mosdns pin unavailable")
    require((POC/"image.lock").read_text().strip()==PIN,"PoC image pin changed")
    sec=out("docker","info","--format","{{json .SecurityOptions}}")
    require("userns" not in sec and "rootless" not in sec,"unsupported Docker UID mapping")
    original_compose=ROOT/"compose.yaml"
    original_cfg=ROOT/"config/vless.json"
    resolved=json.loads(compose(original_compose,"config","--format","json").stdout)
    require(set(resolved["services"])=={"xray"},"unexpected Compose services")
    svc=resolved["services"]["xray"]
    project=prod["Config"]["Labels"].get("com.docker.compose.project")
    require(project and resolved.get("name")==project and svc.get("container_name")=="xray",
            "Compose project mismatch")
    require(svc.get("image")==XRAY and svc.get("user")=="65532:65532"
            and svc.get("read_only") and "ALL" in svc.get("cap_drop",[])
            and not svc.get("cap_add") and not svc.get("privileged"),"unexpected Compose security baseline")
    require(set(resolved.get("networks",{}))=={"default"} and
            not resolved["networks"]["default"].get("external"),"unexpected shared/external network")
    require(not resolved.get("volumes") and not resolved.get("secrets") and not resolved.get("configs"),
            "unsupported additional Compose dependencies")
    require(not svc.get("build") and not svc.get("network_mode") and not svc.get("depends_on"),
            "unsupported Compose dependency")
    require(svc.get("ports"),"production port publication missing")
    volumes=svc.get("volumes",[])
    require(len(volumes)==1 and volumes[0].get("type")=="bind" and
            Path(volumes[0]["source"]).resolve()==(ROOT/"config").resolve()
            and volumes[0].get("target")=="/usr/local/etc/xray"
            and volumes[0].get("read_only"),"unexpected existing mounts")
    cfg=load(original_cfg)
    cfg,domains=gateway_config(cfg)
    BASE.mkdir(mode=0o700)
    backup=BASE/"backup"; backup.mkdir(mode=0o700)
    for f in (original_compose,original_cfg):
        shutil.copy2(f,backup/f.name)
        (backup/f.name).chmod(0o600)
        require(digest(f)==digest(backup/f.name),"backup verification failed")
    write(backup/"original-resolved.json",resolved)
    shutil.copy2(Path(__file__).resolve(),BASE/"deploy.py")
    (BASE/"deploy.py").chmod(0o700)
    empty=BASE/"empty"; empty.mkdir(mode=0o555); empty.chmod(0o555)
    for directory in ("xray-config","candidate-config"):
        d=BASE/directory
        d.mkdir(mode=0o750)
        os.chown(d,0,65532)
        d.chmod(0o750)
    write(BASE/"xray-config/vless.json",cfg,0o640,65532)
    write(BASE/"mosdns.json",load(POC/"config.yaml"),0o640,65532)
    write(BASE/"ru-domains.txt","\n".join(sorted(domains))+"\n",0o640,65532)
    # Preserve existing service, original user configuration and published port.
    svc["restart"]="no"
    svc["pull_policy"]="never"
    svc["command"]=["run","-config","/usr/local/etc/xray/vless.json"]
    svc["labels"]={**(svc.get("labels") or {}),LABEL:"production"}
    tmpfs=svc.get("tmpfs") or []
    require(isinstance(tmpfs,list) and all(isinstance(t,str) and t.split(":")[0]=="/var/log/xray" for t in tmpfs),
            "unexpected production tmpfs; review")
    svc.pop("tmpfs",None)
    svc["volumes"] = [
        {"type":"bind","source":str(BASE/"xray-config"),"target":"/usr/local/etc/xray","read_only":True},
        {"type":"bind","source":str(empty),"target":"/var/log/xray","read_only":True}]
    write(BASE/"production.json",resolved)
    # Candidate has identical routing and hardening but synthetic DNS inbound, no public ports.
    test=json.loads(json.dumps(resolved))
    test["name"]="ru-vpn-mosdns-candidate"
    tsvc=test["services"]["xray"]
    tsvc["container_name"]=names("candidate")[0]
    tsvc["labels"][LABEL]="candidate"
    tsvc.pop("ports",None)
    test["networks"]["default"]["name"]="ru-vpn-mosdns-candidate_default"
    tc=json.loads(json.dumps(cfg))
    tc["inbounds"]=[i for i in tc["inbounds"] if i.get("tag")!="vless-in"]
    require(all(i.get("listen") in ("127.0.0.1","::1") for i in tc["inbounds"]),
            "non-loopback secondary inbound in candidate")
    tc["inbounds"].append({"tag":"vless-in","listen":"127.0.0.1","port":10555,
                          "protocol":"dokodemo-door","settings":{"address":"1.1.1.1",
                          "port":53,"network":"tcp,udp"}})
    # Preserve loopback-only management listeners; no host ports.
    write(BASE/"candidate-config/vless.json",tc,0o640,65532)
    for v in tsvc["volumes"]:
        if v["target"]=="/usr/local/etc/xray":
            v["source"]=str(BASE/"candidate-config")
    write(BASE/"candidate.json",test)
    write(BASE/"unit.service",unit_text())
    originals={str(p):digest(p) for p in (original_compose,original_cfg)}
    candidates={str(BASE/n):digest(BASE/n) for n in
                ("deploy.py","xray-config/vless.json","mosdns.json","ru-domains.txt","production.json",
                 "candidate-config/vless.json","candidate.json","unit.service")}
    backups={str(p):digest(p) for p in backup.iterdir()}
    write(BASE/"manifest.json",{"original":originals,"candidate":candidates,"backup":backups,
                               "project":project,"old_id":prod["Id"]})
    for mode in ("production","candidate"):
        compose(BASE/(mode+".json"),"config","--quiet")
        config_dir=BASE/("xray-config" if mode=="production" else "candidate-config")
        # No production Compose run: validation uses network-none, no ports.
        run("docker","run","--rm","--pull=never","--network","none",
            "--user","65532:65532","--cap-drop","ALL","--security-opt","no-new-privileges:true",
            "--read-only","--memory","128m","--pids-limit","100",
            "--mount",f"type=bind,src={config_dir},dst=/usr/local/etc/xray,readonly",
            "--mount",f"type=bind,src={empty},dst=/var/log/xray,readonly",
            XRAY,"run","-test","-config","/usr/local/etc/xray/vless.json")
    print("Candidate files and original backups staged root-only; Xray config validation PASS",flush=True)
    print("DNS domain policy entries:",len(domains),"; no test example.org; direct IP rules unchanged",flush=True)
    print("Production VLESS inbound preserved; test candidate uses loopback synthetic inbound",flush=True)
    test_candidate()
    current=inspect("xray")
    require(current["Id"]==prod["Id"] and current["State"]["Pid"]==prod["State"]["Pid"],
            "production changed during staging")
    write(BASE/"candidate-pass.json",{"manifest":digest(BASE/"manifest.json"),"time":time.time()})
    print("=== CANDIDATE PASS; PRODUCTION UNCHANGED; APPLY REQUIRES EXPLICIT APPROVAL ===",flush=True)

def guard_snapshot(ns):
    obj=json.loads(out("nsenter","--net="+ns,"nft","-j","list","table","inet","mosdns_poc"))
    rules=[x["rule"] for x in obj["nftables"] if "rule" in x]
    require(len(rules)==6 and {r.get("comment") for r in rules}==COMMENTS,"guard rule mismatch")
    for r in rules:
        for e in r["expr"]:
            if "counter" in e:
                e["counter"]["packets"]=0; e["counter"]["bytes"]=0
    return json.dumps(obj,sort_keys=True)

def domain_policy(values):
    result=set()
    for value in values:
        if value=="domain:рф":
            value="domain:xn--p1ai"
        require(isinstance(value,str) and re.fullmatch(r"domain:[a-zA-Z0-9.-]+",value),
                "unsupported direct domain matcher")
        result.add(value.lower())
    return result

def validate_production(config_path=None, domains_path=None):
    config_path=Path(config_path or BASE/"xray-config/vless.json")
    domains_path=Path(domains_path or BASE/"ru-domains.txt")
    require(config_path.parent==BASE/"xray-config" and domains_path.parent==BASE,
            "validation candidate must use the managed config directories")
    # The deployment manifest describes the historical migration, not live state.
    # Keep the accepted static Mosdns configuration pinned; only its domain list
    # is operationally mutable. Do not depend on historical backups or candidates.
    require(digest(BASE/"mosdns.json")==
            "015c68206151f03db545300aa653533ea25e09c1b64e5c5ebad7584fd7c02d4d",
            "static Mosdns configuration changed; review")
    cfg=load(config_path)
    domains=domain_policy(d for rule in cfg["routing"]["rules"]
                          if rule.get("outboundTag")=="direct"
                          for d in rule.get("domain",[]))
    require(domains==domain_policy(domains_path.read_text().splitlines()),
            "Xray/Mosdns domain policy mismatch")
    require({"domain:ru","domain:xn--p1ai"} <= domains,
            "required direct suffixes missing from Gateway policy")
    resolved=json.loads(compose(BASE/"production.json","config","--format","json").stdout)
    require(set(resolved["services"])=={"xray"},"unexpected services")
    svc=resolved["services"]["xray"]
    require(svc.get("image")==XRAY and svc.get("pull_policy")=="never"
            and svc.get("user")=="65532:65532" and svc.get("restart")=="no"
            and svc.get("read_only") and "ALL" in svc.get("cap_drop",[])
            and not svc.get("cap_add") and not svc.get("privileged")
            and not svc.get("network_mode") and not svc.get("devices")
            and not svc.get("pid") and not svc.get("ipc"),
            "unsafe Xray service configuration")
    require(any(x in ("no-new-privileges:true","no-new-privileges=true")
                for x in svc.get("security_opt",[]))
            and not any("unconfined" in x for x in svc.get("security_opt",[])),
            "unsafe Xray security options")
    require(svc.get("container_name")=="xray"
            and svc.get("labels",{}).get(LABEL)=="production"
            and svc.get("command")==["run","-config","/usr/local/etc/xray/vless.json"],
            "unexpected managed Xray invocation")
    expected={str(BASE/"xray-config"):"/usr/local/etc/xray",
              str(BASE/"empty"):"/var/log/xray"}
    mounts=svc.get("volumes",[])
    require(len(mounts)==len(expected) and all(
            v.get("type")=="bind" and v.get("read_only")
            and expected.get(v.get("source"))==v.get("target")
            for v in mounts) and {v["source"] for v in mounts}==set(expected),
            "unexpected Xray mounts")
    require(out("docker","image","inspect","-f","{{.Id}}",PIN)==PIN,
            "Mosdns pin unavailable")
    run("docker","run","--rm","--pull=never","--network","none",
        "--user","65532:65532","--cap-drop","ALL","--security-opt","no-new-privileges:true",
        "--read-only","--memory","128m","--pids-limit","100",
        "--mount",f"type=bind,src={BASE/'xray-config'},dst=/usr/local/etc/xray,readonly",
        "--mount",f"type=bind,src={BASE/'empty'},dst=/var/log/xray,readonly",
        XRAY,"run","-test","-config","/usr/local/etc/xray/"+config_path.name)

def supervise(mode):
    xn,mn=names(mode)
    stopping=False
    def stop(*_):
        nonlocal stopping
        stopping=True
    signal.signal(signal.SIGTERM,stop)
    signal.signal(signal.SIGINT,stop)
    fd=None
    lock=None
    try:
        if mode=="candidate":
            baseline()
        else:
            # Serialize startup against persistent client changes.
            lock=open(ROOT/".vpn-user.lock","a")
            # Stop must remain possible while an operator holds the lock.
            while True:
                require(not stopping,"stop requested")
                try:
                    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(0.1)
            validate_production()
        require(not stopping,"stop requested")
        cleanup(mode)
        compose(BASE/(mode+".json"),"up","-d","--no-deps","--force-recreate","xray")
        x=managed(xn,mode)
        require(x and x["State"]["Running"] and x["HostConfig"]["RestartPolicy"]["Name"]=="no",
                "Xray not running with controlled restart")
        require(x["Config"]["User"]=="65532:65532" and
                x["HostConfig"]["ReadonlyRootfs"] and "ALL" in x["HostConfig"]["CapDrop"],
                "Xray runtime hardening mismatch")
        xp=x["State"]["Pid"]
        fd=os.open(f"/proc/{xp}/ns/net",os.O_RDONLY)
        st=os.fstat(fd); identity=(st.st_dev,st.st_ino)
        require(identity!=nsid("self"),"host namespace prohibited")
        if mode=="candidate":
            require(identity!=nsid(inspect("xray")["State"]["Pid"]),"production namespace prohibited")
        ns=f"/proc/{os.getpid()}/fd/{fd}"
        def enter(*args,**kw):
            return run("nsenter","--net="+ns,*args,**kw)
        def check_x():
            p=managed(xn,mode)
            require(p and p["Id"]==x["Id"] and p["State"]["Running"] and
                    p["State"]["Pid"]==xp and nsid(xp)==identity,"Xray generation changed")
        uid_map=Path(f"/proc/{xp}/uid_map").read_text().splitlines()
        require(any(a==b and a<=65531 and a+n>65532 for a,b,n in
                    (map(int,l.split()) for l in uid_map)),"UID remap unsupported")
        require(Path(f"/proc/{xp}/status").read_text().split("Uid:")[1].split()[0]=="65532",
                "Xray live UID mismatch")
        check_x()
        require(enter("nft","list","table","inet","mosdns_poc",check=False).returncode!=0,
                "stale guard; refuse start")
        enter("nft","-c","-f","-",data=RULES)
        enter("nft","-f","-",data=RULES)
        expected=guard_snapshot(ns)
        check_x()
        require(not stopping,"stop requested")
        mid=out("docker","create","--pull=never","--name",mn,"--restart=no",
                "--label",LABEL+"="+mode,"--network","container:"+x["Id"],
                "--user","65531:65532","--cap-drop","ALL","--security-opt","no-new-privileges:true",
                "--read-only","--memory","128m","--pids-limit","100","--log-driver","local",
                "--log-opt","max-size=5m","--log-opt","max-file=2",
                "--mount",f"type=bind,src={BASE/'mosdns.json'},dst=/etc/mosdns/config.yaml,readonly",
                "--mount",f"type=bind,src={BASE/'ru-domains.txt'},dst=/etc/mosdns/ru-domains.txt,readonly",
                PIN,"start","-c","/etc/mosdns/config.yaml")
        check_x()
        require(guard_snapshot(ns)==expected and not stopping,"guard changed before start")
        run("docker","start",mid)
        def check_pair():
            check_x()
            d=managed(mn,mode)
            require(d and d["Id"]==mid and d["State"]["Running"] and
                    nsid(d["State"]["Pid"])==identity,"Mosdns generation changed")
            require(d["HostConfig"]["RestartPolicy"]["Name"]=="no" and
                    Path(f"/proc/{d['State']['Pid']}/status").read_text().split("Uid:")[1].split()[0]=="65531",
                    "Mosdns restart policy/UID mismatch")
            require(guard_snapshot(ns)==expected,"guard changed")
        time.sleep(2)
        check_pair()
        # Verify listeners, not external upstream availability: outage must not restart the pair.
        for flag,port in (("-lnt",10891),("-lnt",10554),("-lnu",10554)):
            lines=enter("ss","-H",flag).stdout.splitlines()
            require([l.split()[3] for l in lines if len(l.split())>=4 and
                     l.split()[3].endswith(":"+str(port))]==["127.0.0.1:"+str(port)],
                    "missing or non-loopback listener")
        notify("--ready","--status=Guarded Xray and Mosdns running")
        if lock is not None:
            lock.close()
            lock=None
        print("Guarded pair ready",flush=True)
        while not stopping:
            check_pair()
            time.sleep(1)
    finally:
        try:
            if fd is not None: os.close(fd)
            cleanup(mode)
        finally:
            if lock is not None:
                lock.close()

def wait_pair(mode,old=None,timeout=100):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            a,b=[managed(n,mode) for n in names(mode)]
            if a and b and a["State"]["Running"] and b["State"]["Running"] and (
                    old is None or (a["Id"]!=old[0] and b["Id"]!=old[1])):
                unit=TEST_UNIT if mode=="candidate" else UNIT
                if out("systemctl","show",unit,"-p","ActiveState","--value")=="active":
                    return a,b
        except (RuntimeError,OSError):
            pass
        time.sleep(1)
    raise RuntimeError("guarded pair readiness timeout")

def test_candidate():
    require(run("systemctl","is-active",TEST_UNIT,check=False).returncode!=0,"candidate unit already active")
    try:
        run("systemd-run","--unit="+TEST_UNIT,"--property=Type=notify","--property=NotifyAccess=all",
            "--property=Restart=on-failure","--property=RestartSec=3","--property=TimeoutStartSec=120",
            "--property=TimeoutStopSec=45","--property=StartLimitIntervalSec=120","--property=StartLimitBurst=5",
            "--property=ExecStopPost=/usr/bin/python3 "+str(BASE/"deploy.py")+" cleanup candidate",
            "/usr/bin/python3",str(BASE/"deploy.py"),"supervise","candidate",timeout=150)
        def checks(old=None):
            a,b=wait_pair("candidate",old)
            for domain in ("ya.ru","example.com"):
                for protocol in ("udp","tcp"):
                    run("nsenter","-t",str(a["State"]["Pid"]),"-n","python3",str(BASE/"deploy.py"),
                        "dns-worker",domain,"10555",protocol,timeout=20)
                    print("Candidate DNS through Xray:",domain,protocol,"PASS",flush=True)
            return a,b
        a,b=checks()
        run("docker","kill","--signal=KILL",a["Id"])
        a,b=checks((a["Id"],b["Id"]))
        print("Systemd recovery after Xray SIGKILL: PASS",flush=True)
        run("docker","kill","--signal=KILL",b["Id"])
        checks((a["Id"],b["Id"]))
        print("Systemd recovery after Mosdns SIGKILL: PASS",flush=True)
    finally:
        run("systemctl","stop",TEST_UNIT,check=False,timeout=60)
        cleanup("candidate")
        require(not any(lookup(n) for n in names("candidate")),"candidate cleanup failed")
        network="ru-vpn-mosdns-candidate_default"
        if run("docker","network","inspect",network,check=False).returncode==0:
            nd=json.loads(out("docker","network","inspect",network))[0]
            require(nd.get("Labels",{}).get("com.docker.compose.project")=="ru-vpn-mosdns-candidate"
                    and not nd.get("Containers"),"candidate network not exclusively owned/empty")
            run("docker","network","rm",nd["Id"])

def client_records(path):
    cfg=load(path)
    inbound=next(i for i in cfg["inbounds"] if i.get("tag")=="vless-in")
    return sorted(json.dumps(u,sort_keys=True) for u in inbound["settings"]["clients"])

def rollback():
    # This command is the original migration rollback, not operational restore.
    # Do not reactivate revoked clients or lose later additions.
    with open(ROOT/".vpn-user.lock","a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        require(client_records(BASE/"xray-config/vless.json")==client_records(ROOT/"config/vless.json"),
                "clients changed since migration; legacy rollback refused")
        rollback_migration()

def rollback_migration():
    m=original_baseline()
    # Recovery must not depend on unmodified candidate files.
    if UNIT_PATH.exists():
        require(digest(UNIT_PATH)==m["candidate"][str(BASE/"unit.service")],
                "unit was changed; manual review")
        run("systemctl","stop",UNIT,check=False,timeout=90)
        state=out("systemctl","show",UNIT,"-p","ActiveState","--value")
        require(state in ("inactive","failed"),"managed unit not stopped")
        run("systemctl","disable",UNIT,timeout=90)
        UNIT_PATH.unlink()
        run("systemctl","daemon-reload")
    for name in reversed(names("production")):
        cid=lookup(name)
        if cid and inspect(cid)["Config"]["Labels"].get(LABEL)=="production":
            run("docker","rm","-f","-v",cid)
    compose(BASE/"backup/original-resolved.json","up","-d","--no-deps","--force-recreate","xray")
    d=inspect("xray")
    require(d["State"]["Running"] and d["HostConfig"]["RestartPolicy"]["Name"]=="unless-stopped",
            "original Xray rollback verification failed")
    print("Original Xray restored; actual VPN client check still required",flush=True)

def apply():
    baseline()
    require(load(BASE/"candidate-pass.json")["manifest"]==digest(BASE/"manifest.json"),
            "candidate acceptance missing or changed")
    require(not UNIT_PATH.exists() and not lookup("mosdns"),"existing managed production; stop")
    old=inspect("xray")
    require(old["Id"]==load(BASE/"manifest.json")["old_id"] and old["State"]["Running"],
            "production changed since preparation")
    require(old["Config"]["Image"]==XRAY and
            old["HostConfig"]["RestartPolicy"]["Name"]=="unless-stopped","original baseline changed")
    # The original Compose/config remain intact; disable independent restart by removing old container.
    # Any failure after this point attempts rollback, not a silent success.
    try:
        run("docker","rm","-f",old["Id"])
        shutil.copy2(BASE/"unit.service",UNIT_PATH)
        UNIT_PATH.chmod(0o644)
        run("systemctl","daemon-reload")
        run("systemctl","enable","--now",UNIT,timeout=150)
        a,b=wait_pair("production")
        for domain in ("ya.ru","example.com"):
            for protocol in ("udp","tcp"):
                run("nsenter","-t",str(a["State"]["Pid"]),"-n","python3",str(BASE/"deploy.py"),
                    "dns-worker",domain,"10554",protocol,timeout=20)
        print("Guarded production pair and direct DNS smoke PASS; real VPN client acceptance pending",flush=True)
    except Exception:
        print("Cutover failed; attempting rollback",flush=True)
        rollback()
        raise

if __name__=="__main__":
    os.umask(0o077)
    try:
        require(os.geteuid()==0,"root required")
        args=sys.argv[1:]
        if args==["prepare"]: prepare()
        elif args==["apply","--confirm-downtime"]: apply()
        elif args==["rollback","--confirm-downtime"]: rollback()
        elif len(args)==2 and args[0]=="supervise": supervise(args[1])
        elif len(args)==2 and args[0]=="cleanup": cleanup(args[1])
        elif len(args)==4 and args[0]=="dns-worker": dns_worker(args[1],int(args[2]),args[3])
        else: raise RuntimeError("use prepare; apply/rollback require --confirm-downtime")
    except Exception as e:
        print("NOT PASS:",type(e).__name__,str(e),file=sys.stderr)
        sys.exit(1)
