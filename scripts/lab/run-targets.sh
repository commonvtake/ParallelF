#!/bin/sh
# Builds the Security Lab's educational targets in the mitigation matrix and
# runs their exploit-checks in an isolated container:
#   --network none, read-only root filesystem, no capabilities,
#   no new privileges, sources mounted read-only.
#
#   scripts/lab/run-targets.sh [target ...]
# Results: lab-results/results.json and lab-results/mitigation-matrix.md.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
out="$here/lab-results"
mkdir -p "$out"
chmod 0777 "$out"
docker build -q -t parallelf/lab-targets:dev "$here/lab/targets" >/dev/null
exec docker run --rm \
  --network none \
  --read-only --tmpfs /tmp:exec,size=512m --tmpfs /home/lab:size=64m \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --memory 1g --pids-limit 256 \
  -e TMPDIR=/tmp \
  -v "$here/lab/targets:/targets:ro" \
  -v "$out:/out" \
  parallelf/lab-targets:dev --out /out "$@"
