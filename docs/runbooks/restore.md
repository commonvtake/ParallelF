# Runbook: back up and restore the database

**Targets:** RPO 24 h (nightly backup), RTO 1 h. `make restore-drill` measures the actual recovery time; CI runs it on every pull request.

## What is backed up

| Data | How | Notes |
|---|---|---|
| PostgreSQL schemas `core`, `cloud`, `vpn`, `netguard`, `lab`, `ai` | `pg_dump -Fc` per schema, piped into `age` | Includes each schema's migration version, grants and audit chain |
| Keycloak | Not backed up | The realm is code (`deploy/keycloak/realm`), imported at start |
| Secrets (`.env`) | Not backed up by `make backup` | Keep an encrypted copy in a password manager |
| VM base images, lab targets | Not backed up | Re-downloadable or in the repository |

Backups are encrypted to an **age public key**, so the host that makes them cannot read them. The private key restores them, so keep it off that host if you can (a password manager or an offline copy). Losing it means losing every backup.

## Set up once

```sh
sudo apt install age
make backup-key            # creates ~/.config/parallelf/backup.agekey, prints the recipient
# add the printed PF_BACKUP_AGE_RECIPIENT=age1... line to .env
```

Nightly backups (RPO 24 h) on a host with the stack, using cron:

```cron
15 3 * * *  cd ~/parallelf && make backup >> ~/parallelf-backup.log 2>&1
```

Copy `backups/` somewhere else, for example another disk or object storage. The files are already encrypted. Keep 14 dailies and 8 weeklies.

## Back up now

```sh
make backup                # -> backups/<UTC timestamp>/{<schema>.dump.age, manifest.json}
```

## Restore

1. Stop the services that write, keeping the database up:
   ```sh
   docker compose --env-file .env -f deploy/compose/compose.yaml stop gateway dashboard core cloud vpn netguard lab ai
   ```
   If the database volume is lost, recreate it instead:
   ```sh
   docker compose --env-file .env -f deploy/compose/compose.yaml --profile obs down
   docker volume rm parallelf_postgres-data
   docker compose --env-file .env -f deploy/compose/compose.yaml up --detach postgres
   docker compose --env-file .env -f deploy/compose/compose.yaml run --rm --no-deps db-init   # roles and empty schemas
   ```
2. Restore. Every file is checked against the manifest first, and each schema is restored in one transaction:
   ```sh
   make restore BACKUP=backups/20261212T031500Z PF_BACKUP_AGE_IDENTITY=~/.config/parallelf/backup.agekey
   ```
3. Start everything and check:
   ```sh
   make up
   make verify                 # smoke test
   ```
   Then verify every audit chain, in the dashboard (each section's Audit tab) or via `GET /api/v1/{cloud,vpn,network,lab,ai}/audit/verify`.
4. Agents (node agent, gateway agent, sensor) reconnect by themselves. Their tokens are in the restored database. Anything they reported after the backup is reported again on their next sync.

## Drill

```sh
make restore-drill         # DESTRUCTIVE: deletes the postgres volume
```

The drill does the following:

1. Records a marker project and the length of every audit chain.
2. Backs up, using a throwaway key unless you set `PF_BACKUP_AGE_RECIPIENT` and `PF_BACKUP_AGE_IDENTITY`.
3. Deletes the volume and runs the recovery steps above.
4. Checks that the marker exists and every chain verifies with no entry lost.
5. Prints the recovery time.
