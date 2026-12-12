#!/usr/bin/env bash
# Deploys the Helm chart on a fresh single-node k3s and checks it the way
# lab-prod would be checked (CI job "Kubernetes"). Needs: docker, sudo,
# helm, age; .env from `make init`.
#
#   1. images built and imported into k3s; namespace with Pod Security "restricted"
#   2. helm install --wait: everything ready, every pod admitted
#   3. smoke test through port-forwards
#   4. NetworkPolicy: a pod reaches PostgreSQL only with the client label
#   5. helm upgrade with the same values changes nothing
#   6. the backup CronJob writes an encrypted backup that decrypts
set -euo pipefail
cd "$(dirname "$0")/../.."
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
NS=parallelf
set -a; . ./.env; set +a
pass() { printf '  PASS  %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1"; exit 1; }

echo "== Images"
docker compose --env-file .env -f deploy/compose/compose.yaml build --quiet core cloud vpn netguard lab gateway ai dashboard
for svc in core cloud vpn netguard lab gateway ai dashboard; do docker tag "parallelf-$svc" "parallelf/$svc:ci"; done
docker build --quiet -f deploy/docker/backup.Dockerfile -t parallelf/backup:ci . >/dev/null
docker save parallelf/{core,cloud,vpn,netguard,lab,gateway,ai,dashboard,backup}:ci | sudo k3s ctr images import - >/dev/null
pass "9 images built and imported into k3s"

echo "== Install"
make helm-files >/dev/null
helm lint deploy/helm/parallelf -f deploy/helm/values-ci.yaml --set backup.recipient=age1placeholder >/dev/null
make k8s-apparmor k8s-namespace k8s-secret K8S_NS=$NS >/dev/null
key=$(mktemp -d)/backup.agekey
age-keygen -o "$key" 2>/dev/null
recipient=$(age-keygen -y "$key")
start=$(date +%s)
helm install parallelf deploy/helm/parallelf -n $NS -f deploy/helm/values-ci.yaml \
  --set backup.recipient="$recipient"
scripts/ops/k8s-wait.sh $NS 600
took=$(( $(date +%s) - start ))
kubectl -n $NS get pods -o wide
pass "helm install: every Deployment, the StatefulSet and every Job ready or complete in ${took}s (target < 600s)"
[ "$(kubectl get ns $NS -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')" = restricted ] || fail "namespace does not enforce restricted"
if kubectl -n $NS get events --field-selector reason=FailedCreate -o name | grep -q .; then
  kubectl -n $NS get events --field-selector reason=FailedCreate; fail "a pod was refused"
fi
nonroot=$(kubectl -n $NS get pods -o jsonpath='{range .items[*]}{.spec.securityContext.runAsNonRoot}{"\n"}{end}' | sort -u)
[ "$nonroot" = true ] || fail "a pod may run as root"
pass "Pod Security \"restricted\" enforced; every pod admitted and running as non-root"

echo "== Smoke test"
kubectl -n $NS port-forward svc/gateway 8000:8000 >/tmp/pf-gw.log 2>&1 &
kubectl -n $NS port-forward svc/keycloak 8080:8080 >/tmp/pf-kc.log 2>&1 &
kubectl -n $NS port-forward svc/dashboard 3000:3000 >/tmp/pf-db.log 2>&1 &
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
for _ in $(seq 30); do curl -sf -o /dev/null http://localhost:8000/healthz && curl -sf -o /dev/null http://localhost:8080/realms/parallelf && break; sleep 2; done
scripts/dev/verify.sh

echo "== NetworkPolicy"
# A new pod joins the policy sets a few seconds after it starts, so the probe
# retries for up to a minute before concluding it is blocked.
probe() { # name, labels -> 0 when PostgreSQL accepts a connection from such a pod
  kubectl -n $NS run "$1" --restart=Never --image=postgres:17-alpine --labels="$2" \
    --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":70,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"'"$1"'","image":"postgres:17-alpine","command":["sh","-c","for i in $(seq 20); do pg_isready -h postgres -t 2 \u0026\u0026 exit 0; sleep 1; done; exit 1"],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' >/dev/null
  for _ in $(seq 120); do
    phase=$(kubectl -n $NS get pod "$1" -o jsonpath='{.status.phase}')
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 1
  done
  echo "    $1 ($2): $phase: $(kubectl -n $NS logs "$1" 2>&1 | tail -1)"
  kubectl -n $NS delete pod "$1" --wait=false >/dev/null
  [ "$phase" = Succeeded ]
}
if probe np-denied app=debug; then fail "an unlabelled pod reached PostgreSQL"; fi
probe np-allowed "app=debug,parallelf.io/postgres-client=true" || fail "a labelled pod could not reach PostgreSQL"
pass "a debug pod reaches PostgreSQL only with parallelf.io/postgres-client=true"

echo "== Upgrade with no changes"
state() { kubectl -n $NS get deploy,statefulset,job -o jsonpath='{range .items[*]}{.kind}/{.metadata.name}={.metadata.generation}{"\n"}{end}' | sort; }
before=$(state)
helm upgrade parallelf deploy/helm/parallelf -n $NS -f deploy/helm/values-ci.yaml --set backup.recipient="$recipient" >/dev/null
scripts/ops/k8s-wait.sh $NS 300 >/dev/null
after=$(state)
[ "$before" = "$after" ] || { diff <(echo "$before") <(echo "$after"); fail "helm upgrade changed resources"; }
pass "helm upgrade with the same values left all $(echo "$after" | wc -l) workloads untouched"

echo "== Backup"
kubectl -n $NS create job backup-now --from=cronjob/backup >/dev/null
kubectl -n $NS wait --for=condition=complete job/backup-now --timeout=5m >/dev/null
log=$(kubectl -n $NS logs job/backup-now)
echo "$log" | sed 's/^/    /'
[ "$(echo "$log" | grep -c '\.dump\.age')" = 6 ] || fail "the backup does not hold 6 encrypted dumps"
dir=$(echo "$log" | sed -n 's/^backup written to //p')
kubectl -n $NS run backup-read --restart=Never --image=parallelf/backup:ci --image-pull-policy=Never --quiet \
  --overrides='{"spec":{"securityContext":{"runAsNonRoot":true,"runAsUser":70,"fsGroup":70,"seccompProfile":{"type":"RuntimeDefault"}},"volumes":[{"name":"b","persistentVolumeClaim":{"claimName":"backups"}}],"containers":[{"name":"backup-read","image":"parallelf/backup:ci","imagePullPolicy":"Never","command":["sleep","300"],"volumeMounts":[{"name":"b","mountPath":"/backups"}],"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' >/dev/null
kubectl -n $NS wait --for=condition=Ready pod/backup-read --timeout=2m >/dev/null
kubectl -n $NS exec backup-read -- cat "$dir/core.dump.age" | age -d -i "$key" | head -c 5 | grep -q PGDMP || fail "the core dump does not decrypt to a pg_dump archive"
kubectl -n $NS delete pod backup-read --wait=false >/dev/null
pass "the backup CronJob wrote 6 age-encrypted dumps; core decrypts to a pg_dump archive"
echo
echo "Kubernetes checks passed."
