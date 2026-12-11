#!/bin/bash
# usage: fit_global_scaler.sh OUT.json ROOT [ROOT ...]
# Fits the FL module's global scaler (fit_global_scaler.py) with the FL
# image's own SLIPS code and Python, in a network-less container; the dataset
# roots are mounted read-only at their own paths.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
img=federation_network-slips:latest
out=$(realpath -m "$1")
shift
mkdir -p "$(dirname "$out")"
mounts=()
roots=()
sources=()
for r in "$@"; do
    r=$(realpath "$r")
    mounts+=(-v "$r:$r:ro")
    roots+=("$r")
    # a git checkout is recorded as its remote @ commit (reproducible)
    url=$(git -c safe.directory='*' -C "$r" remote get-url origin 2>/dev/null || true)
    rev=$(git -c safe.directory='*' -C "$r" rev-parse HEAD 2>/dev/null || true)
    sources+=("${url:+$url@$rev}")
done
src=$(IFS=';'; echo "${sources[*]}")
commit=$(docker image inspect "$img" \
    --format '{{index .Config.Labels "org.stratosphere.slips.commit"}}')
grp=$(getent group datasets | cut -d: -f3 || true)
docker run --rm --network none -u "$(id -u):$(id -g)" \
    ${grp:+--group-add "$grp"} -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -e SLIPS_COMMIT="$commit" -e DATASET_SOURCES="$src" \
    -v "$here/fit_global_scaler.py:/fit_global_scaler.py:ro" \
    -v "$(dirname "$out"):/out" "${mounts[@]}" \
    --entrypoint python3 "$img" -I /fit_global_scaler.py \
    "/out/$(basename "$out")" "${roots[@]}" 2>&1 | grep -v Warning
