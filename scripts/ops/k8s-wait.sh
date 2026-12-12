#!/usr/bin/env bash
# Waits until the release in namespace $1 is ready: every Job complete,
# every StatefulSet and Deployment rolled out, within $2 seconds.
#
# (Not `helm --wait`: the backup volume binds only when its first backup
# runs, because k3s' local-path storage waits for a consumer.)
set -euo pipefail
ns="${1:?namespace}"
timeout="${2:-600}"
deadline=$(( $(date +%s) + timeout ))
left() { echo $(( deadline - $(date +%s) ))s; }

kubectl -n "$ns" wait --for=condition=complete job --all --timeout="$(left)"
for kind in statefulset deployment; do
  for name in $(kubectl -n "$ns" get "$kind" -o name); do
    kubectl -n "$ns" rollout status "$name" --timeout="$(left)"
  done
done
