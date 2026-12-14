#!/usr/bin/env bash
set -euo pipefail
umask 077

DIR=/opt/xray-relay-test/mosdns
XRAY_IMAGE=$(docker inspect -f '{{.Config.Image}}' xray)
RELAY=xray-mosdns-poc
DNS=mosdns-poc

cd "$DIR"

MOS_IMAGE=$(cat image.lock)

echo "=== MOSDNS IMAGE ==="
echo "$MOS_IMAGE"

for NAME in "$RELAY" "$DNS"; do
    if docker container inspect "$NAME" >/dev/null 2>&1; then
        echo "ERROR: container $NAME already exists"
        exit 1
    fi
done

cleanup() {
    docker rm -f "$DNS" "$RELAY" \
        >/dev/null 2>&1 || true
}

trap cleanup EXIT

# Separate PoC policy. Never overwrite existing exceptions.

if [ ! -f ru-domains.txt ]; then
    printf '%s\n' \
        'domain:ru' \
        'domain:xn--p1ai' \
        'domain:example.org' > ru-domains.txt
fi

# Build configurations from the tested relay.

python3 <<'PY'
import json
from pathlib import Path

cfg = json.loads(
    Path("../relay.json").read_text()
)

cfg["log"] = {
    "loglevel": "warning",
    "access": ""
}

nl = [out for out in cfg["outbounds"] if out.get("tag") == "nl-relay"]
assert len(nl) == 1 and nl[0].get("protocol") == "vless"
cfg["inbounds"] = [{
    "tag": "dns-socks",
    "listen": "127.0.0.1",
    "port": 10891,
    "protocol": "socks",
    "settings": {"auth": "noauth", "udp": False}
}]
cfg["outbounds"] = [{"tag": "blocked", "protocol": "blackhole"}, nl[0]]

cfg["routing"] = {
    "domainStrategy": "AsIs",
    "rules": [{
        "type": "field",
        "inboundTag": ["dns-socks"],
        "ip": ["1.1.1.1/32", "9.9.9.10/32"],
        "port": "443",
        "network": "tcp",
        "outboundTag": "nl-relay"
    }]
}

Path("relay-poc.json").write_text(
    json.dumps(cfg, indent=2)
)

plugins = []

def plugin(tag, kind, args):
    plugins.append({
        "tag": tag,
        "type": kind,
        "args": args
    })

for tag, host, ip, global_dns in [
    ("yandex1", "common.dot.dns.yandex.net",
     "77.88.8.8", False),
    ("yandex2", "common.dot.dns.yandex.net",
     "77.88.8.1", False),
    ("cloudflare", "cloudflare-dns.com",
     "1.1.1.1", True),
    ("quad9", "dns10.quad9.net",
     "9.9.9.10", True)
]:
    upstream = {
        "addr": f"https://{host}/dns-query",
        "dial_addr": f"{ip}:443",
        "enable_http3": False,
        "insecure_skip_verify": False
    }

    if global_dns:
        upstream["socks5"] = "127.0.0.1:10891"

    plugin(tag, "forward", {
        "concurrent": 1,
        "upstreams": [upstream]
    })

for tag, primary, secondary in [
    ("ru_fallback", "yandex1", "yandex2"),
    ("global_fallback", "cloudflare", "quad9")
]:
    plugin(tag, "fallback", {
        "primary": primary,
        "secondary": secondary,
        "threshold": 1500,
        "always_standby": False
    })

plugin("ru_sequence", "sequence", [
    {"exec": "$ru_fallback"}
])

plugin("main", "sequence", [
    {
        "matches": "qname &/etc/mosdns/ru-domains.txt",
        "exec": "goto ru_sequence"
    },
    {"exec": "$global_fallback"}
])

for protocol in ("udp", "tcp"):
    plugin(f"{protocol}_listener", f"{protocol}_server", {
        "entry": "main",
        "listen": "127.0.0.1:10554"
    })

Path("config.yaml").write_text(json.dumps({
    "log": {"level": "info"},
    "plugins": plugins
}, indent=2))

print("Configurations generated.")
PY

chown root:65532 \
    relay-poc.json config.yaml ru-domains.txt

chmod 0640 \
    relay-poc.json config.yaml ru-domains.txt

HARDEN=(
    --user 65532:65532
    --cap-drop ALL
    --security-opt no-new-privileges:true
    --read-only
    --memory 128m
    --pids-limit 100
    --log-driver local
    --log-opt max-size=5m
    --log-opt max-file=2
)

echo "=== VALIDATE XRAY ==="

docker run --rm "${HARDEN[@]}" \
    -v "$DIR/relay-poc.json:/etc/xray/relay.json:ro" \
    "$XRAY_IMAGE" run -test \
    -config /etc/xray/relay.json

echo "=== START TEST RELAY ==="

docker run -d --name "$RELAY" \
    "${HARDEN[@]}" \
    --label mosdns.poc=true --restart=no \
    -v "$DIR/relay-poc.json:/etc/xray/relay.json:ro" \
    "$XRAY_IMAGE" run \
    -config /etc/xray/relay.json

echo "=== START MOSDNS ==="

"$DIR/start-mosdns.sh" "$RELAY" "$DNS" "$DIR/config.yaml"
PID=$(docker inspect -f '{{.State.Pid}}' "$RELAY")
test "$PID" -gt 1

sleep 3

if [ "$(docker inspect -f '{{.State.Running}}' "$DNS")" != true ]; then
    docker logs "$DNS"
    exit 1
fi

echo "=== DNS RECORD TESTS ==="

nsenter -t "$PID" -n python3 <<'PY'
import os
import socket
import struct
import time
import sys

failures = []

def read_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("Unexpected EOF")
        data += chunk
    return data

def query(domain, kind, qtype, tcp=False):
    ident = int.from_bytes(os.urandom(2), "big")
    packet = struct.pack("!6H", ident, 256, 1, 0, 0, 0)

    for part in domain.split("."):
        label = part.encode("idna")
        packet += bytes([len(label)]) + label

    packet += b"\0" + struct.pack("!HH", qtype, 1)
    started = time.monotonic()
    name = f"{domain} {kind} {'TCP' if tcp else 'UDP'}"

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
        ) as s:
            s.settimeout(12)
            s.connect(("127.0.0.1", 10554))

            if tcp:
                s.sendall(struct.pack("!H", len(packet)) + packet)
                size = struct.unpack("!H", read_exact(s, 2))[0]
                response = read_exact(s, size)
            else:
                s.send(packet)
                response = s.recv(65535)

        rid, flags, qd, an, ns, ar = struct.unpack(
            "!6H", response[:12]
        )

        if rid != ident or not flags & 0x8000:
            raise ValueError("Invalid response")

        expected = 3 if domain.endswith(".invalid") else 0
        if flags & 15 != expected or (expected == 0 and qtype == 1 and not an):
            raise ValueError(f"Unexpected RCODE={flags & 15}, answers={an}")

        ms = (time.monotonic() - started) * 1000

        print(
            f"{name:48} RCODE={flags & 15} "
            f"| Answers={an} | {ms:.0f} ms"
        )

    except Exception as e:
        failures.append(name)
        print(f"{name:48} FAILED: {e}")

for domain, kind, qtype in [
    ("ya.ru", "A", 1),
    ("ya.ru", "AAAA", 28),
    ("example.com", "A", 1),
    ("example.com", "AAAA", 28),
    ("example.org", "A", 1),
    ("google.com", "MX", 15),
    ("example.com", "TXT", 16),
    ("cloudflare.com", "HTTPS", 65),
    ("ru", "NS", 2),
    ("com", "NS", 2),
    ("nonexistent-test.invalid", "A", 1)
]:
    query(domain, kind, qtype)

query("ya.ru", "A", 1, True)
query("example.com", "A", 1, True)
sys.exit(bool(failures))
PY

echo "=== XRAY RELAY LOG ==="
docker logs --tail 40 "$RELAY" 2>&1

echo "=== MOSDNS LOG ==="
docker logs --tail 30 "$DNS" 2>&1

echo "=== EGRESS COUNTERS ==="
nsenter -t "$PID" -n nft list table inet mosdns_poc

echo "=== RESOURCE USAGE ==="
docker stats --no-stream "$RELAY" "$DNS"

echo "=== TEST COMPLETED ==="
echo "Production unchanged."
echo "Configurations retained in $DIR."
