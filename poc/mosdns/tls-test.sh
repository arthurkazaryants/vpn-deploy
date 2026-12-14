#!/usr/bin/env bash
# PoC only. Acceptance status: pending runtime execution.
set -euo pipefail
umask 077
cd /opt/xray-relay-test/mosdns
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
command -v openssl ip docker nsenter python3 >/dev/null

X="xray-tls-test-$$"
M="mosdns-tls-test-$$"
WORK=$(mktemp -d)
S1=""
S2=""

cleanup() {
    [[ -z "$S1" ]] || kill "$S1" 2>/dev/null || true
    [[ -z "$S2" ]] || kill "$S2" 2>/dev/null || true
    docker rm -f "$M" "$X" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

XRAY=$(docker inspect -f '{{.Config.Image}}' xray)

docker run -d --pull=never --name "$X" \
    --label mosdns.poc=true --restart=no \
    --user 65532:65532 --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --read-only --memory 128m --pids-limit 100 \
    -v "$PWD/relay-poc.json:/etc/xray/relay.json:ro" \
    "$XRAY" run -config /etc/xray/relay.json

./start-mosdns.sh "$X" "$M" "$PWD/config.yaml"

PID=$(docker inspect -f '{{.State.Pid}}' "$X")
test "$PID" -gt 1

exec 9<"/proc/$PID/ns/net"
NS="/proc/$$/fd/9"
NSID=$(stat -Lc '%d:%i' "$NS")
PROD=$(docker inspect -f '{{.State.Pid}}' xray)
test "$PROD" -gt 1

[[ "$NSID" != "$(stat -Lc '%d:%i' /proc/self/ns/net)" ]]
[[ "$NSID" != "$(stat -Lc '%d:%i' "/proc/$PROD/ns/net")" ]]
[[ "$NSID" == "$(stat -Lc '%d:%i' "/proc/$PID/ns/net")" ]]
[[ "$NSID" == "$(stat -Lc '%d:%i' "/proc/$(docker inspect -f '{{.State.Pid}}' "$M")/ns/net")" ]]

# Redirect upstream addresses ONLY inside PoC namespace.
nsenter --net="$NS" ip addr add 77.88.8.8/32 dev lo
nsenter --net="$NS" ip addr add 77.88.8.1/32 dev lo

openssl req -x509 -newkey rsa:2048 -nodes \
    -days 1 \
    -subj '/CN=common.dot.dns.yandex.net' \
    -addext 'subjectAltName=DNS:common.dot.dns.yandex.net' \
    -keyout "$WORK/key.pem" \
    -out "$WORK/cert.pem" \
    >"$WORK/cert-generation.log" 2>&1

nsenter --net="$NS" openssl s_server \
    -accept 77.88.8.8:443 \
    -cert "$WORK/cert.pem" \
    -key "$WORK/key.pem" -www \
    >"$WORK/yandex1.log" 2>&1 &
S1=$!

nsenter --net="$NS" openssl s_server \
    -accept 77.88.8.1:443 \
    -cert "$WORK/cert.pem" \
    -key "$WORK/key.pem" -www \
    >"$WORK/yandex2.log" 2>&1 &
S2=$!

sleep 2

echo "=== MOCK TLS UPSTREAMS ==="

nsenter --net="$NS" python3 - <<'PY'
import socket
import ssl
import struct

# Positive control: mock endpoints are reachable.
# Verification disabled ONLY in this diagnostic probe.
ctx = ssl._create_unverified_context()

for ip in ("77.88.8.8", "77.88.8.1"):
    with socket.create_connection((ip, 443), timeout=3) as s:
        with ctx.wrap_socket(
            s, server_hostname="common.dot.dns.yandex.net"
        ) as tls:
            print(ip, tls.version(), "MOCK REACHABLE")

print("=== MOSDNS TLS REJECTION TEST ===")

packet = bytes.fromhex(
    "123401000001000000000000"
    "0279610272750000010001"
)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(12)
    s.connect(("127.0.0.1", 10554))
    s.send(packet)
    reply = s.recv(65535)

qid, flags, qd, an, _, _ = struct.unpack("!6H", reply[:12])
assert qid == 0x1234 and flags & 0x8000
assert flags & 15 == 2 and an == 0
print("PASS: SERVFAIL, zero answers")
PY

docker logs "$M" >"$WORK/mosdns.log" 2>&1

echo "=== CERTIFICATE VALIDATION ==="

python3 - "$WORK/mosdns.log" <<'PY'
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()

for tag in ("yandex1", "yandex2"):
    matches = [
        line for line in lines
        if tag in line
        and "x509" in line
        and "unknown authority" in line
    ]
    assert matches, f"FAIL: certificate rejection not proven for {tag}"
    print(matches[0])
    print(f"PASS: {tag} rejected untrusted certificate")
PY

echo "=== TLS TEST PASSED ==="
docker inspect -f '{{.Name}} {{.State.Status}}' xray
