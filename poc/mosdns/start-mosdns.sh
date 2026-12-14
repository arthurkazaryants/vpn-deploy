#!/usr/bin/env bash
# PoC only: install UID egress guard BEFORE starting mosdns.
set -euo pipefail
umask 077
DIR=/opt/xray-relay-test/mosdns
RELAY=${1:?relay name required}
DNS=${2:?dns name required}
CONFIG=${3:?config path required}
IMAGE=$(cat "$DIR/image.lock")
[[ "$IMAGE" == "sha256:e649f541891ad8ec763552d5264f6f57154ab1cfe2791844589bfb23c6b11d3b" ]]
[[ -f "$CONFIG" && -f "$DIR/ru-domains.txt" ]]
# Rootful Docker without UID remapping is the supported PoC baseline.
SECURITY=$(docker info --format '{{json .SecurityOptions}}')
if [[ "$SECURITY" == *userns* || "$SECURITY" == *rootless* ]]; then
    echo 'ERROR: UID mapping requires separate validation' >&2; exit 1
fi
RID=$(docker inspect -f '{{.Id}}' "$RELAY")
[[ $(docker inspect -f '{{index .Config.Labels "mosdns.poc"}}' "$RID") == true ]]
[[ $(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$RID") == no ]]
PID=$(docker inspect -f '{{.State.Pid}}' "$RID")
[[ "$PID" =~ ^[0-9]+$ && "$PID" -gt 1 ]]
# Hold a reference to the exact namespace. Never run nft in the host namespace.
exec 9<"/proc/$PID/ns/net"
NS="/proc/$$/fd/9"
NSID=$(stat -Lc '%d:%i' "$NS")
[[ "$NSID" != "$(stat -Lc '%d:%i' /proc/self/ns/net)" ]]
PROD_PID=$(docker inspect -f '{{.State.Pid}}' xray)
[[ "$PROD_PID" =~ ^[0-9]+$ && "$PROD_PID" -gt 1 ]]
[[ "$NSID" != "$(stat -Lc '%d:%i' "/proc/$PROD_PID/ns/net")" ]]
awk '$1<=65531 && $1+$3>65532 && $1==$2 {ok=1} END{exit !ok}' "/proc/$PID/uid_map"
[[ $(awk '/^Uid:/{print $2}' "/proc/$PID/status") == 65532 ]]
check_relay() {
    [[ $(docker inspect -f '{{.State.Pid}}' "$RID") == "$PID" ]]
    [[ $(stat -Lc '%d:%i' "/proc/$PID/ns/net") == "$NSID" ]]
}
check_relay
# Pre-DNAT output hook: a request to Docker's embedded resolver must not
# become an allowed connection after address/port translation.
RULES=$(cat <<'NFT'
table inet mosdns_poc {
    chain output {
        type filter hook output priority -150; policy accept;
        meta skuid 65531 ip daddr 127.0.0.11 counter drop comment "embedded-resolver"
        meta skuid 65531 ip daddr { 77.88.8.8, 77.88.8.1 } tcp dport 443 counter accept comment "ru-doh"
        meta skuid 65531 oifname "lo" ip daddr 127.0.0.1 tcp dport 10891 counter accept comment "nl-socks"
        meta skuid 65531 oifname "lo" ip daddr 127.0.0.1 ct direction reply ct state established udp sport 10554 counter accept comment "dns-udp-reply"
        meta skuid 65531 oifname "lo" ip daddr 127.0.0.1 ct direction reply ct state established tcp sport 10554 counter accept comment "dns-tcp-reply"
        meta skuid 65531 counter drop comment "deny-other-v4-v6"
    }
}
NFT
)
# Do not accumulate duplicate rules or replace any pre-existing table.
if nsenter --net="$NS" nft list table inet mosdns_poc >/dev/null 2>&1; then
    echo 'ERROR: guard table exists; recreate the PoC relay' >&2; exit 1
fi
printf '%s\n' "$RULES" | nsenter --net="$NS" nft -c -f -
printf '%s\n' "$RULES" | nsenter --net="$NS" nft -f -
nsenter --net="$NS" nft list table inet mosdns_poc
check_relay
CID=''
cleanup_failed() { if [[ -n "$CID" ]]; then docker rm -f "$CID" >/dev/null 2>&1 || true; fi; }
trap cleanup_failed EXIT
CID=$(docker create --pull=never --name "$DNS" --restart=no \
    --label mosdns.poc=true --network "container:$RID" \
    --user 65531:65532 --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --memory 128m --pids-limit 100 --log-driver local \
    --log-opt max-size=5m --log-opt max-file=2 \
    --mount "type=bind,src=$CONFIG,dst=/etc/mosdns/config.yaml,readonly" \
    --mount "type=bind,src=$DIR/ru-domains.txt,dst=/etc/mosdns/ru-domains.txt,readonly" \
    "$IMAGE" start -c /etc/mosdns/config.yaml)
check_relay
nsenter --net="$NS" nft list table inet mosdns_poc >/dev/null
# Controlled lifecycle only: never use docker restart/start on these containers.
docker start "$CID" >/dev/null
MPID=$(docker inspect -f '{{.State.Pid}}' "$CID")
[[ "$MPID" =~ ^[0-9]+$ && "$MPID" -gt 1 ]]
[[ $(stat -Lc '%d:%i' "/proc/$MPID/ns/net") == "$NSID" ]]
[[ $(awk '/^Uid:/{print $2}' "/proc/$MPID/status") == 65531 ]]
check_relay
trap - EXIT
printf 'Mosdns started in guarded PoC namespace %s\n' "$NSID"
