#!/bin/sh
# In-cluster backup (the chart's CronJob): one pg_dump -Fc per schema,
# streamed through age, plus a manifest; then old backups are pruned.
# Same file layout as scripts/ops/backup.sh, so scripts/ops/restore.sh
# restores either.
set -euo pipefail   # a failed pg_dump must fail the backup, not leave an empty file
: "${PF_BACKUP_AGE_RECIPIENT:?}"
# A new pod joins the NetworkPolicy sets a few seconds after it starts.
for _ in $(seq 60); do pg_isready -t 2 >/dev/null 2>&1 && break; sleep 1; done
pg_isready -t 5
dir="${PF_BACKUP_DIR:-/backups}/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$dir"
schemas="core cloud vpn netguard lab ai"
for schema in $schemas; do
  pg_dump -Fc -n "$schema" | age -r "$PF_BACKUP_AGE_RECIPIENT" -o "$dir/$schema.dump.age"
done
{
  printf '{\n  "created_at": "%s",\n  "postgres": "%s",\n  "files": [\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(pg_dump --version)"
  sep=""
  for schema in $schemas; do
    f="$dir/$schema.dump.age"
    printf '%s    {"schema": "%s", "file": "%s", "bytes": %s, "sha256": "%s"}' \
      "$sep" "$schema" "$schema.dump.age" "$(stat -c %s "$f")" "$(sha256sum "$f" | cut -d' ' -f1)"
    sep=",
"
  done
  printf '\n  ]\n}\n'
} > "$dir/manifest.json"
find "${PF_BACKUP_DIR:-/backups}" -mindepth 1 -maxdepth 1 -type d -mtime "+${PF_BACKUP_KEEP_DAYS:-14}" -exec rm -rf {} +
echo "backup written to $dir"
ls -l "$dir"
