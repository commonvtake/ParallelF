#!/usr/bin/env bash
# Restore a backup made by backup.sh into the running database.
#
#   make restore BACKUP=backups/<timestamp> PF_BACKUP_AGE_IDENTITY=~/.config/parallelf/backup.agekey
#
# Checks every file against the manifest first, then restores each schema
# with `pg_restore --clean --if-exists` in a single transaction, so a schema
# is either fully restored or untouched. Run it against a database whose
# roles exist (db-init), for example after recreating the volume; restart
# the services afterwards.
set -euo pipefail
cd "$(dirname "$0")/../.."

backup="${1:?usage: restore.sh <backup directory>}"
: "${PF_BACKUP_AGE_IDENTITY:?set PF_BACKUP_AGE_IDENTITY to the age private key file}"
COMPOSE=(docker compose --env-file .env -f deploy/compose/compose.yaml)
command -v age >/dev/null || { echo "age is not installed (apt install age)" >&2; exit 1; }

manifest="$backup/manifest.json"
mapfile -t entries < <(python3 -c '
import json, sys
for f in json.load(open(sys.argv[1]))["files"]:
    print(f["schema"], f["file"], f["sha256"])' "$manifest")

for entry in "${entries[@]}"; do
  read -r schema file sum <<<"$entry"
  echo "$sum  $backup/$file" | sha256sum --check --quiet || { echo "$file does not match the manifest" >&2; exit 1; }
done
echo "all ${#entries[@]} files match the manifest"

for entry in "${entries[@]}"; do
  read -r schema file _ <<<"$entry"
  age -d -i "$PF_BACKUP_AGE_IDENTITY" "$backup/$file" \
    | "${COMPOSE[@]}" exec -T postgres pg_restore -U postgres -d parallelf --clean --if-exists --single-transaction --exit-on-error
  echo "  restored $schema"
done
