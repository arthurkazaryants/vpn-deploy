#!/usr/bin/env bash
set -euo pipefail
umask 077

DIR=/opt/xray-relay-test/mosdns
XRAY=$(docker inspect -f '{{.Config.Image}}' xray)

X=xray-dns-integration-$$
M=mosdns-integration-$$

WORK=$(mktemp -d "$DIR/.integration.XXXXXX")

cleanup() {
    docker rm -f "$M" "$X" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}

trap cleanup EXIT

export DIR WORK

python3 <<'PY'
import os
import json
from pathlib import Path

work = Path(os.environ["WORK"])
base = Path(os.environ["DIR"])

cfg = json.loads(
    Path("/opt/xray/config/vless.json").read_text()
)

assert cfg["outbounds"][0]["tag"] == "blocked"
assert any(
    x["tag"] == "nl-relay"
    for x in cfg["outbounds"]
)
assert any(
    x.get("tag") == "vless-in"
    for x in cfg["inbounds"]
)

cfg["log"] = {
    "loglevel": "info",
    "access": ""
}

# Simulate client traffic entering the existing routing policy.
cfg["inbounds"] = [
    {
        "tag": "vless-in",
        "listen": "127.0.0.1",
        "port": 10555,
        "protocol": "dokodemo-door",
        "settings": {
            "address": "1.1.1.1",
            "port": 53,
            "network": "tcp,udp"
        }
    },
    {
        "tag": "dns-socks",
        "listen": "127.0.0.1",
        "port": 10891,
        "protocol": "socks",
        "settings": {
            "auth": "noauth",
            "udp": False
        }
    }
]

cfg["outbounds"].append({
    "tag": "dns-to-mosdns",
    "protocol": "freedom",
    "settings": {
        "redirect": "127.0.0.1:10554",
        "finalRules": [{
            "action": "allow",
            "ip": ["127.0.0.1/32"],
            "port": "10554",
            "network": "tcp,udp"
        }]
    }
})

rules = cfg["routing"]["rules"]

# Keep existing security rules before DNS interception.
position = next(
    i for i, rule in enumerate(rules)
    if rule.get("outboundTag") in ("direct", "nl-relay")
)

rules.insert(position, {
    "type": "field",
    "inboundTag": ["vless-in"],
    "port": "53",
    "network": "tcp,udp",
    "outboundTag": "dns-to-mosdns"
})

# SOCKS is restricted to approved Global DoH endpoints.
rules[0:0] = [
    {
        "type": "field",
        "inboundTag": ["dns-socks"],
        "ip": ["1.1.1.1/32", "9.9.9.10/32"],
        "port": "443",
        "network": "tcp",
        "outboundTag": "nl-relay"
    },
    {
        "type": "field",
        "inboundTag": ["dns-socks"],
        "outboundTag": "blocked"
    }
]

mos = json.loads(
    (base / "config.yaml").read_text()
)

# Neither DNS nor SOCKS is exposed on the bridge interface.
for plugin in mos["plugins"]:
    if plugin["type"] in ("tcp_server", "udp_server"):
        plugin["args"]["listen"] = "127.0.0.1:10554"

for name, data in [
    ("xray.json", cfg),
    ("mosdns.yaml", mos)
]:
    path = work / name
    path.write_text(json.dumps(data, indent=2))
    os.chown(path, 0, 65532)
    os.chmod(path, 0o640)

print("Integration configuration generated.")
print("Existing production routing retained.")
PY

HARDEN=(
    --user 65532:65532
    --cap-drop ALL
    --security-opt no-new-privileges:true
    --read-only
    --memory 128m
    --pids-limit 100
    --log-driver local
    --log-opt max-size=5m
)

echo "=== VALIDATE CONFIGURATION ==="

docker run --rm "${HARDEN[@]}" \
    -v "$WORK/xray.json:/etc/xray/test.json:ro" \
    "$XRAY" run -test -config /etc/xray/test.json

echo "=== START INTEGRATION XRAY ==="

docker run -d --name "$X" "${HARDEN[@]}" --label mosdns.poc=true --restart=no \
    -v "$WORK/xray.json:/etc/xray/test.json:ro" \
    "$XRAY" run -config /etc/xray/test.json

echo "=== START MOSDNS ==="

"$DIR/start-mosdns.sh" "$X" "$M" "$WORK/mosdns.yaml"

sleep 2

PID=$(docker inspect -f '{{.State.Pid}}' "$X")
test "$PID" -gt 1

echo "=== INTERNAL LISTENERS ==="
nsenter -t "$PID" -n ss -lntup

cat > "$WORK/query.py" <<'PY'
import os
import socket
import struct
import sys

def query(domain, qtype, tcp=False):
    qid = int.from_bytes(os.urandom(2), "big")
    packet = struct.pack("!6H", qid, 256, 1, 0, 0, 0)

    for label in domain.split("."):
        label = label.encode("idna")
        packet += bytes([len(label)]) + label

    packet += b"\0" + struct.pack("!HH", qtype, 1)

    def read_exact(sock, size):
        result = b""
        while len(result) < size:
            part = sock.recv(size - len(result))
            if not part:
                raise OSError("Unexpected EOF")
            result += part
        return result

    with socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    ) as s:
        s.settimeout(5)
        s.connect(("127.0.0.1", 10555))

        if tcp:
            s.sendall(struct.pack("!H", len(packet)) + packet)
            size = struct.unpack("!H", read_exact(s, 2))[0]
            reply = read_exact(s, size)
        else:
            s.send(packet)
            reply = s.recv(65535)

    rid, flags, qd, an, ns, ar = struct.unpack(
        "!6H", reply[:12]
    )

    assert rid == qid and flags & 0x8000
    return flags & 15, an

if len(sys.argv) > 1:
    for domain in ["ya.ru", "example.com"]:
        try:
            rcode, answers = query(domain, 1)
        except OSError:
            print(domain, "PASS: DNS unavailable")
        else:
            assert rcode == 2 and answers == 0
            print(domain, "PASS: SERVFAIL")
else:
    tests = [
        ("ya.ru", 1, False, 0),
        ("example.org", 1, False, 0),
        ("example.com", 1, False, 0),
        ("example.com", 28, False, 0),
        ("google.com", 15, False, 0),
        ("example.com", 16, False, 0),
        ("cloudflare.com", 65, False, 0),
        ("example.com", 1, True, 0),
        ("nonexistent-test.invalid", 1, False, 3)
    ]

    for domain, qtype, tcp, expected in tests:
        rcode, answers = query(domain, qtype, tcp)

        ok = rcode == expected and (
            answers > 0 if expected == 0 else answers == 0
        )

        print(
            f"{'PASS' if ok else 'FAIL'} | "
            f"{domain} | TYPE={qtype} | "
            f"{'TCP' if tcp else 'UDP'} | "
            f"RCODE={rcode} | ANSWERS={answers}"
        )
        assert ok
PY

echo "=== DNS THROUGH XRAY ==="

nsenter -t "$PID" -n python3 "$WORK/query.py"

echo "=== EGRESS COUNTERS ==="
nsenter -t "$PID" -n nft list table inet mosdns_poc

echo "=== MOSDNS SERVICE FAILURE ==="

docker stop -t 2 "$M" >/dev/null

nsenter -t "$PID" -n python3 "$WORK/query.py" down

echo "=== XRAY ROUTING LOG ==="
docker logs --tail 60 "$X" 2>&1

echo "=== PRODUCTION STATUS ==="
docker inspect -f '{{.Name}} {{.State.Status}}' xray

echo "=== INTEGRATION TEST PASSED ==="
