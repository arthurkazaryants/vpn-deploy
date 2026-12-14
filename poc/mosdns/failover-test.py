#!/usr/bin/env python3

import ipaddress
import json
import os
import socket
import struct
import sys
import subprocess
import tempfile
import time
from pathlib import Path

DIR = Path("/opt/xray-relay-test/mosdns")
PORT = 10554

def run(*args, capture=False, check=True):
    return subprocess.run(
        args, check=check, text=True,
        capture_output=capture
    ).stdout


HARDEN = [
    "--user", "65532:65532",
    "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges:true",
    "--read-only",
    "--memory", "128m",
    "--pids-limit", "100",
    "--log-driver", "local",
    "--log-opt", "max-size=5m"
]

def failover_targets(config):
    try:
        relay, = [outbound for outbound in config["outbounds"]
                  if outbound.get("tag") == "nl-relay" and outbound.get("protocol") == "vless"]
        endpoint = relay["settings"]
        if "vnext" in endpoint:
            if "address" in endpoint or "port" in endpoint:
                raise ValueError
            endpoint, = endpoint["vnext"]
        address = ipaddress.IPv4Address(endpoint["address"])
        port = endpoint["port"]
        if (not isinstance(endpoint["address"], str) or address.is_unspecified
                or address.is_multicast or type(port) is not int or not 1 <= port <= 65535):
            raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError):
        raise ValueError("relay-poc.json must define one nl-relay VLESS endpoint with an IPv4 literal and TCP port") from None

    return {
        "yandex1": ("77.88.8.8", "443"),
        "yandex2": ("77.88.8.1", "443"),
        "nl": (str(address), str(port)),
    }


def query(domain, expected):
    qid = int.from_bytes(os.urandom(2), "big")
    packet = struct.pack("!6H", qid, 256, 1, 0, 0, 0)

    for part in domain.split("."):
        label = part.encode("idna")
        packet += bytes([len(label)]) + label

    packet += b"\0" + struct.pack("!HH", 1, 1)
    start = time.monotonic()

    try:
        with socket.socket(
            socket.AF_INET, socket.SOCK_DGRAM
        ) as s:
            s.settimeout(12)
            s.connect(("127.0.0.1", PORT))
            s.send(packet)
            reply = s.recv(65535)

        rid, flags, qd, an, ns, ar = struct.unpack(
            "!6H", reply[:12]
        )

        if rid != qid or not flags & 0x8000:
            raise ValueError("Invalid DNS response")

        rcode = flags & 15
        if rcode != expected or (expected == 0 and not an) or (expected == 2 and an):
            raise ValueError(f"Unexpected RCODE={rcode}, answers={an}")
        print(
            f"{domain:20} RCODE={flags & 15} "
            f"Answers={an} "
            f"{(time.monotonic()-start)*1000:.0f} ms",
            flush=True
        )

    except Exception as e:
        print(f"{domain:20} FAILED: {e}", flush=True)
        raise

def scenario(title, blocked):
    cfg = json.loads((DIR / "relay-poc.json").read_text())
    targets = failover_targets(cfg)
    XRAY = run(
        "docker", "inspect", "-f",
        "{{.Config.Image}}", "xray",
        capture=True
    ).strip()
    print(f"\n=== {title} ===", flush=True)

    relay = f"xray-dns-failover-{os.getpid()}"
    dns = f"mosdns-failover-{os.getpid()}"

    with tempfile.TemporaryDirectory(dir=DIR) as work:
        config = Path(work) / "relay.json"

        # Cloudflare failure inside the SOCKS relay.
        if "cloudflare" in blocked:
            cfg["routing"]["rules"].insert(0, {
                "type": "field",
                "inboundTag": ["dns-socks"],
                "ip": ["1.1.1.1/32"],
                "port": "443",
                "outboundTag": "blocked"
            })

        config.write_text(json.dumps(cfg))
        os.chown(config, 0, 65532)
        os.chmod(config, 0o640)

        nsfd = None
        try:
            run(
                "docker", "run", "-d",
                "--name", relay,
                *HARDEN,
                "--label", "mosdns.poc=true", "--restart=no",
                "-v", f"{config}:/etc/xray/relay.json:ro",
                XRAY, "run",
                "-config", "/etc/xray/relay.json",
                capture=True
            )

            pid = run(
                "docker", "inspect", "-f",
                "{{.State.Pid}}", relay,
                capture=True
            ).strip()

            assert int(pid) > 1
            nsfd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
            ns_path = f"/proc/{os.getpid()}/fd/{nsfd}"
            def ns_id(path):
                st = os.stat(path)
                return st.st_dev, st.st_ino
            production_pid = run("docker", "inspect", "-f", "{{.State.Pid}}",
                                 "xray", capture=True).strip()
            assert int(production_pid) > 1
            assert ns_id(ns_path) != ns_id("/proc/self/ns/net")
            assert ns_id(ns_path) != ns_id(f"/proc/{production_pid}/ns/net")
            assert run("docker", "inspect", "-f", "{{.State.Pid}}", relay,
                       capture=True).strip() == pid

            def iptables(*args, capture=False):
                return run(
                    "nsenter", f"--net={ns_path}",
                    "iptables", "-w", "5",
                    *args, capture=capture
                )

            # These rules exist ONLY inside the test namespace.
            for tag, (ip, port) in targets.items():
                rule = [
                    "-A", "OUTPUT",
                    "-d", ip,
                    "-p", "tcp", "--dport", port,
                    "-m", "comment", "--comment", tag
                ]

                if tag in blocked:
                    rule += [
                        "-j", "REJECT",
                        "--reject-with", "tcp-reset"
                    ]

                iptables(*rule)

            run(str(DIR / "start-mosdns.sh"), relay, dns,
                str(DIR / "config.yaml"))

            time.sleep(2)

            def counters():
                output = iptables(
                    "-nvxL", "OUTPUT", capture=True
                )
                result = {}
                for line in output.splitlines():
                    for tag in targets:
                        if f"/* {tag} */" in line:
                            result[tag] = int(line.split()[0])
                return result

            for domain in [
                "ya.ru",
                "example.org",
                "example.com"
            ]:
                before = counters()
                expected = 2 if (domain in ("ya.ru", "example.org") and {"yandex1", "yandex2"} <= blocked) or (domain == "example.com" and "nl" in blocked) else 0
                run("nsenter", f"--net={ns_path}", "python3", __file__,
                    "--query", domain, str(expected))
                after = counters()

                print(
                    "Packets:",
                    " | ".join(
                        f"{tag}=+{after.get(tag, 0)-before.get(tag, 0)}"
                        for tag in targets
                    ),
                    flush=True
                )

            print("--- EGRESS COUNTERS ---", flush=True)
            run("nsenter", f"--net={ns_path}", "nft", "list", "table", "inet", "mosdns_poc")

            print("--- XRAY LOG ---", flush=True)
            run("docker", "logs", "--tail", "20", relay)

            print("--- MOSDNS LOG ---", flush=True)
            run("docker", "logs", "--tail", "15", dns)

        finally:
            if nsfd is not None: os.close(nsfd)
            run("docker", "rm", "-f", dns, check=False)
            run("docker", "rm", "-f", relay, check=False)

if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) == 4 and sys.argv[1] == "--query":
        query(sys.argv[2], int(sys.argv[3]))
        sys.exit(0)
    scenario("NORMAL", set())
    scenario("CLOUDFLARE DOWN", {"cloudflare"})
    scenario("YANDEX PRIMARY DOWN", {"yandex1"})
    scenario("NL DOWN", {"nl"})
    scenario("BOTH YANDEX DOWN", {"yandex1", "yandex2"})

    print("\n=== TEST COMPLETED ===")
    print("Production configuration unchanged.")
