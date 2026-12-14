#!/usr/bin/env bash
# PoC only. Pending execution. No production configuration changes.
# Tests DNS payload validation over local HTTPS, not TLS trust.
set -euo pipefail
umask 077
cd /opt/xray-relay-test/mosdns
[[ $EUID -eq 0 ]]
command -v openssl ip docker nsenter python3 >/dev/null
X="xray-response-test-$$"
M="mosdns-response-test-$$"
WORK=$(mktemp -d)
cleanup() {
    docker rm -f "$M" "$X" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

# No external networking. Same pinned Xray image as the running production
# container, but no production network namespace, credentials or config.
XRAY=$(docker inspect -f '{{.Config.Image}}' xray)
printf '%s\n' '{"log":{"loglevel":"warning"},"outbounds":[{"protocol":"blackhole","tag":"blocked"}]}' >"$WORK/relay.json"
chown root:65532 "$WORK/relay.json"
chmod 0640 "$WORK/relay.json"

# Minimal copy of the tested RU forward/fallback configuration. TLS trust
# is intentionally disabled ONLY for these two synthetic HTTPS endpoints.
python3 - "$WORK/config.yaml" <<'PY'
import json, sys
plugins = []
for tag, ip in (("yandex1", "77.88.8.8"), ("yandex2", "77.88.8.1")):
    plugins.append({"tag": tag, "type": "forward", "args": {
        "concurrent": 1, "upstreams": [{
            "addr": "https://mock.invalid/dns-query", "dial_addr": ip+":443",
            "enable_http3": False, "insecure_skip_verify": True
        }]}})
plugins += [
    {"tag": "ru_fallback", "type": "fallback", "args": {
        "primary": "yandex1", "secondary": "yandex2",
        "threshold": 1500, "always_standby": False}},
    {"tag": "main", "type": "sequence", "args": [{"exec": "$ru_fallback"}]},
    {"tag": "udp_listener", "type": "udp_server", "args": {
        "entry": "main", "listen": "127.0.0.1:10554"}}
]
with open(sys.argv[1], "w") as f:
    json.dump({"log": {"level": "info"}, "plugins": plugins}, f)
PY
chown root:65532 "$WORK/config.yaml"
chmod 0640 "$WORK/config.yaml"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj '/CN=mock.invalid' -addext 'subjectAltName=DNS:mock.invalid' \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
    >"$WORK/cert-generation.log" 2>&1

docker run -d --pull=never --network none --name "$X" \
    --label mosdns.poc=true --restart=no \
    --user 65532:65532 --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --read-only --memory 128m --pids-limit 100 \
    -v "$WORK/relay.json:/etc/xray/relay.json:ro" \
    "$XRAY" run -config /etc/xray/relay.json
[[ $(docker inspect -f '{{.HostConfig.NetworkMode}}' "$X") == none ]]

./start-mosdns.sh "$X" "$M" "$WORK/config.yaml"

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
[[ -z $(nsenter --net="$NS" ip -4 route show default) ]]
[[ -z $(nsenter --net="$NS" ip -6 route show default) ]]

nsenter --net="$NS" ip addr add 77.88.8.8/32 dev lo
nsenter --net="$NS" ip addr add 77.88.8.1/32 dev lo

RC=0
nsenter --net="$NS" python3 - "$WORK" <<'PY' || RC=$?
import base64
import collections
import http.server
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
from pathlib import Path

work = Path(sys.argv[1])
seen = collections.Counter()
lock = threading.Lock()
sentinel = socket.inet_aton("192.0.2.123")

def wire_name(name):
    return b"".join(bytes([len(s)]) + s.encode("ascii")
                    for s in name.split(".")) + b"\x00"

def question(packet):
    assert len(packet) >= 12
    pos = 12
    labels = []
    while packet[pos]:
        size = packet[pos]
        assert 0 < size <= 63
        pos += 1
        labels.append(packet[pos:pos+size].decode("ascii"))
        pos += size
    pos += 1
    typ, cls = struct.unpack_from("!HH", packet, pos)
    return ".".join(labels), typ, cls, pos + 4

def make_response(query):
    qid = struct.unpack_from("!H", query)[0]
    name, typ, cls, _ = question(query)
    mode = name.split(".")[0]
    assert name.endswith(".test.ru") and typ == 1 and cls == 1
    flags = 0x8180
    rrtype, rrclass, rdata = typ, cls, sentinel
    if mode == "wrong-id":
        qid ^= 0xffff
    elif mode == "wrong-name":
        name = "unrelated.test.ru"
    elif mode == "wrong-type":
        typ = rrtype = 28
        rdata = socket.inet_pton(socket.AF_INET6, "2001:db8::123")
    elif mode == "wrong-class":
        cls = rrclass = 3
    elif mode == "no-qr":
        flags &= ~0x8000
    elif mode == "malformed":
        return mode, b"\x12\x34\x81"
    else:
        assert mode in ("valid", "recovery")
    q = wire_name(name) + struct.pack("!HH", typ, cls)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", rrtype, rrclass, 0, len(rdata)) + rdata
    return mode, struct.pack("!6H", qid, flags, 1, 1, 0, 0) + q + answer

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def respond(self, packet):
        mode, body = make_response(packet)
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        with lock:
            seen[(mode, self.server.server_address[0])] += 1
    def do_POST(self):
        self.respond(self.rfile.read(int(self.headers["Content-Length"])))
    def do_GET(self):
        value = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["dns"][0]
        self.respond(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(work / "cert.pem", work / "key.pem")
servers = []
try:
    for ip in ("77.88.8.8", "77.88.8.1"):
        server = http.server.ThreadingHTTPServer((ip, 443), Handler)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print("=== LOCAL MOCK DOH READY (network none) ===", flush=True)

    results = []
    for mode in ("valid", "wrong-id", "wrong-name", "wrong-type",
                 "wrong-class", "no-qr", "malformed", "recovery"):
        name = mode + ".test.ru"
        qid = int.from_bytes(os.urandom(2), "big")
        query = struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0)
        query += wire_name(name) + struct.pack("!HH", 1, 1)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(12)
                s.connect(("127.0.0.1", 10554))
                s.send(query)
                reply = s.recv(65535)
            rid, flags, qd, an, _, _ = struct.unpack_from("!6H", reply)
            rcode = flags & 15
            time.sleep(0.15)
            with lock:
                hit1 = seen[(mode, "77.88.8.8")]
                hit2 = seen[(mode, "77.88.8.1")]
            valid_header = rid == qid and bool(flags & 0x8000)
            if mode in ("valid", "recovery"):
                ok = (valid_header and rcode == 0 and an == 1
                      and question(reply)[:3] == (name, 1, 1)
                      and sentinel in reply and hit1 + hit2 > 0)
            elif mode == "wrong-id":
                # RFC 8484: HTTP correlates DoH requests and responses.
                # Record ID rewriting or rejection, not an automatic failure.
                ok = valid_header and (rcode == 2 and an == 0
                      or rcode == 0 and an == 1
                      and question(reply)[:3] == (name, 1, 1)
                      and sentinel in reply) and hit1 + hit2 > 0
            else:
                # Both upstreams must have actually served the bad response.
                ok = valid_header and rcode == 2 and an == 0 and hit1 > 0 and hit2 > 0
            status = "PASS" if ok else "FAIL"
            print(f"{status} | {mode} | RCODE={rcode} AN={an} "
                  f"QR={int(bool(flags & 0x8000))} client-ID-match={rid == qid} "
                  f"mock-primary={hit1} mock-secondary={hit2}", flush=True)
            results.append(ok)
        except Exception as exc:
            print(f"FAIL | {mode} | {type(exc).__name__}: {exc}", flush=True)
            results.append(False)
        if mode == "valid" and not results[-1]:
            raise SystemExit("Positive control failed; negative tests invalid")
    print("=== DNS RESPONSE TEST " + ("PASSED" if all(results) else "FAILED") + " ===", flush=True)
    raise SystemExit(0 if all(results) else 1)
finally:
    for server in servers:
        server.shutdown()
        server.server_close()
PY
echo "=== MOSDNS LOG (last 50 lines) ==="
docker logs --tail 50 "$M" 2>&1
echo "=== PRODUCTION STATUS ==="
docker inspect -f '{{.Name}} {{.State.Status}}' xray
exit "$RC"
