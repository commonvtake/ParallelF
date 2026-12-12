#!/usr/bin/env bash
# Encrypted logical backup of every ParallelF schema.
#
#   make backup                 # -> backups/<UTC timestamp>/
#
# One `pg_dump -Fc` per schema, each piped straight into `age` for the
# recipient in PF_BACKUP_AGE_RECIPIENT (an age public key; `make backup-key`
# creates one). Nothing unencrypted touches the disk, and this host only
# needs the public key: the private key that restores is kept elsewhere.
# A manifest records each file's size and SHA-256.
set -euo pipefail
cd "$(dirname "$0")/../.."

SCHEMAS=(core cloud vpn netguard lab ai)
COMPOSE=(docker compose --env-file .env -f deploy/compose/compose.yaml)
: "${PF_BACKUP_AGE_RECIPIENT:?set PF_BACKUP_AGE_RECIPIENT in .env (make backup-key)}"
command -v age >/dev/null || { echo "age is not installed (apt install age)" >&2; exit 1; }

dir="${PF_BACKUP_DIR:-backups}/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$dir"
chmod 700 "$dir"
started=$(date +%s)

for schema in "${SCHEMAS[@]}"; do
  "${COMPOSE[@]}" exec -T postgres pg_dump -U postgres -d parallelf -Fc -n "$schema" \
    | age -r "$PF_BACKUP_AGE_RECIPIENT" -o "$dir/$schema.dump.age"
done

{
  printf '{\n  "created_at": "%s",\n  "postgres": "%s",\n  "files": [\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "$("${COMPOSE[@]}" exec -T postgres postgres --version | tr -d '\r')"
  sep=""
  for schema in "${SCHEMAS[@]}"; do
    f="$dir/$schema.dump.age"
    printf '%s    {"schema": "%s", "file": "%s", "bytes": %s, "sha256": "%s"}' \
      "$sep" "$schema" "$(basename "$f")" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
    sep=$',\n'
  done
  printf '\n  ]\n}\n'
} > "$dir/manifest.json"

echo "backup written to $dir in $(( $(date +%s) - started ))s:"
du -sh "$dir"/*.age | sed 's/^/  /'
