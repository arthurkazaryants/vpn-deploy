#!/usr/bin/env bash
# Build the pinned Mosdns image locally.
set -euo pipefail
umask 077
[[ $EUID -eq 0 ]]
COMMIT=33f2d96222a2bf138f4855d5aa207387b6118a1f
TAG=mosdns-local:5.3.4-remediation-33f2d962
BUILDER=mosdns-local-$$
WORK=$(mktemp -d /opt/mosdns-build.XXXXXXXX)
BP=""
CID=""
CREATED=0
cleanup() {
    if [[ -n "$BP" ]]; then kill "$BP" 2>/dev/null || true; wait "$BP" 2>/dev/null || true; fi
    if [[ -n "$CID" ]]; then docker rm "$CID" >/dev/null 2>&1 || true; fi
    if [[ "$CREATED" == 1 ]]; then docker buildx rm "$BUILDER" || echo "WARNING: inspect/remove only builder $BUILDER manually"; fi
    rm -rf -- "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ROOT=$(docker info --format '{{.DockerRootDir}}')
free_kib() {
    df -Pk "$ROOT" /opt | awk 'NR>1 {if (NR==2 || $4<n) n=$4} END {print n}'
}
[[ $(free_kib) -ge 3145728 ]] || { echo "STOP: less than 3 GiB available"; exit 1; }
if docker image inspect "$TAG" >/dev/null 2>&1; then
    echo "STOP: target tag already exists; not overwriting"; exit 1
fi
git init -q "$WORK/src"
git -C "$WORK/src" remote add origin https://github.com/arthurkazaryants/mosdns.git
git -C "$WORK/src" fetch --depth=1 origin "$COMMIT"
git -C "$WORK/src" checkout -q --detach FETCH_HEAD
[[ $(git -C "$WORK/src" rev-parse HEAD) == "$COMMIT" ]]
EPOCH=$(git -C "$WORK/src" show -s --format=%ct HEAD)

# Temporary Dockerfile: preserve pinned images, update metadata, limit Go concurrency.
python3 - "$WORK/src/Dockerfile" "$WORK/Dockerfile" "$EPOCH" <<'PY'
from pathlib import Path
import sys
src, dst, epoch = sys.argv[1:]
s = Path(src).read_text()
for old, new in (
    ("ARG SOURCE_DATE_EPOCH=1797164917", "ARG SOURCE_DATE_EPOCH="+epoch),
    ("-X main.version=841d399", "-X main.version=33f2d962"),
    ("CGO_ENABLED=0 GOOS=linux GOARCH=amd64", "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOMAXPROCS=1 GOFLAGS=-p=1"),
):
    assert s.count(old) == 1, f"Unexpected Dockerfile baseline: {old}"
    s = s.replace(old, new)
Path(dst).write_text(s)
PY
printf '[worker.oci]\n  max-parallelism = 1\n' >"$WORK/buildkitd.toml"
docker buildx create --name "$BUILDER" --driver docker-container \
    --driver-opt memory=512m,memory-swap=896m,cpu-period=100000,cpu-quota=90000,restart-policy=no \
    --buildkitd-config "$WORK/buildkitd.toml"
CREATED=1

echo "=== BUILD START ==="
docker buildx build --builder "$BUILDER" --platform linux/amd64 \
    --progress plain --load --provenance=false \
    --label "org.opencontainers.image.revision=$COMMIT" \
    --label "org.opencontainers.image.source=https://github.com/arthurkazaryants/mosdns" \
    -f "$WORK/Dockerfile" -t "$TAG" "$WORK/src" &
BP=$!
while kill -0 "$BP" 2>/dev/null; do
    if [[ $(free_kib) -lt 1048576 ]]; then
        echo "STOP: disk reserve below 1 GiB"
        kill "$BP" 2>/dev/null || true
        docker stop -t 2 "buildx_buildkit_$BUILDER"0 >/dev/null 2>&1 || true
        exit 1
    fi
    sleep 2
done
wait "$BP"
BP=""
echo "=== LOCAL IMAGE ==="
docker image inspect "$TAG" --format 'ID={{.Id}} SIZE={{.Size}} USER={{.Config.User}} PLATFORM={{.Os}}/{{.Architecture}} REVISION={{index .Config.Labels "org.opencontainers.image.revision"}}'
[[ $(docker image inspect "$TAG" --format '{{.Config.User}} {{.Os}}/{{.Architecture}}') == "65531:65532 linux/amd64" ]]
CID=$(docker create --network none "$TAG")
docker cp "$CID:/usr/bin/mosdns" "$WORK/mosdns"
EXPECTED_ID=$(<"$(dirname -- "${BASH_SOURCE[0]}")/image.lock")
EXPECTED_BINARY=a32100ac50c0c51a39842dfbe8b4abfa2a313db13a6a9bbf89142fce189b1db4
ACTUAL_BINARY=$(sha256sum "$WORK/mosdns" | awk '{print $1}')
ACTUAL_ID=$(docker image inspect "$TAG" --format '{{.Id}}')
printf 'Binary SHA256: %s\nImage ID: %s\n' "$ACTUAL_BINARY" "$ACTUAL_ID"
[[ "$ACTUAL_BINARY" == "$EXPECTED_BINARY" ]] || { echo 'STOP: binary differs from accepted baseline'; exit 1; }
[[ "$ACTUAL_ID" == "$EXPECTED_ID" ]] || { echo 'STOP: image ID differs from accepted baseline; review build metadata and perform targeted acceptance before changing pin'; exit 1; }
if docker container inspect xray >/dev/null 2>&1; then
    echo "=== PRODUCTION STATUS ==="
    docker inspect -f '{{.Name}} {{.State.Status}}' xray
fi
echo "=== BUILD MATCHED ACCEPTED IMAGE AND BINARY (runtime acceptance pending) ==="
df -h "$ROOT"
