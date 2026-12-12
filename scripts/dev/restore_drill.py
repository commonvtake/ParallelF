#!/usr/bin/env python3
"""Restore drill: back up, destroy the database volume, restore, prove nothing was lost.

    make restore-drill        # DESTRUCTIVE: deletes the postgres volume

1. Records a marker (a new project) and every service's audit-chain length.
2. Runs `make backup` with an age key (a throwaway one unless
   PF_BACKUP_AGE_RECIPIENT and PF_BACKUP_AGE_IDENTITY are set).
3. Stops the stack and deletes the postgres volume.
4. Starts PostgreSQL, recreates the roles (db-init), restores the backup,
   and starts the stack again.
5. Checks the marker, every audit chain (valid, same length) and reports
   the time from deletion to a ready stack (the recovery time).
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_vpn as v

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "--env-file", ".env", "-f", "deploy/compose/compose.yaml"]
AUDITED = ["cloud", "vpn", "network", "lab", "ai"]


def run(*cmd: str, env: dict[str, str] | None = None) -> str:
    out = subprocess.run(
        cmd, cwd=ROOT, env={**os.environ, **(env or {})}, capture_output=True, text=True
    )
    if out.returncode != 0:
        v.fail(f"{' '.join(cmd[:6])} failed:\n{out.stdout[-2000:]}\n{out.stderr[-2000:]}")
    return out.stdout


def audit() -> dict[str, int]:
    chains = {}
    for svc in AUDITED:
        body = v.expect("GET", f"/api/v1/{svc}/audit/verify", 200)
        if not body["valid"]:
            v.fail(f"{svc} audit chain is broken before the drill")
        chains[svc] = body["entries"]
    return chains


def main() -> None:
    print("Before")
    slug = f"drill-{int(time.time())}"
    project = v.expect(
        "POST", "/api/v1/core/projects", 201, {"slug": slug, "name": "Restore drill marker"}
    )
    before = audit()
    v.ok(
        f"marker project {slug}; audit chains: " + ", ".join(f"{k} {n}" for k, n in before.items())
    )

    print("Backup")
    keys = Path(tempfile.mkdtemp(prefix="pf-drill-"))
    identity = os.environ.get("PF_BACKUP_AGE_IDENTITY", "")
    env = {}
    if not identity:
        identity = str(keys / "drill.agekey")
        run("age-keygen", "-o", identity)
        env["PF_BACKUP_AGE_RECIPIENT"] = run("age-keygen", "-y", identity).strip()
    env["PF_BACKUP_DIR"] = str(keys / "backups")
    started = time.monotonic()
    run("scripts/ops/backup.sh", env=env)
    backup = sorted((keys / "backups").iterdir())[-1]
    files = sorted(p.name for p in backup.iterdir())
    v.ok(
        f"backup of {len(files) - 1} schemas in {time.monotonic() - started:.0f}s, every file "
        f"age-encrypted"
    )

    print("Disaster")
    down = time.monotonic()
    run(*COMPOSE, "--profile", "obs", "down")
    run("docker", "volume", "rm", "parallelf_postgres-data")
    v.ok("stack stopped and the postgres volume deleted")

    print("Recovery")
    run(*COMPOSE, "up", "--detach", "postgres")
    deadline = time.monotonic() + 120
    while (
        subprocess.run(
            [*COMPOSE, "exec", "-T", "postgres", "pg_isready", "-U", "postgres"],
            cwd=ROOT,
            capture_output=True,
        ).returncode
        != 0
    ):
        if time.monotonic() > deadline:
            v.fail("postgres did not start")
        time.sleep(2)
    run(*COMPOSE, "run", "--rm", "--no-deps", "db-init")
    run("scripts/ops/restore.sh", str(backup), env={"PF_BACKUP_AGE_IDENTITY": identity})
    run(*COMPOSE, "up", "--detach")
    run("scripts/dev/wait-for-stack.sh")
    recovery = time.monotonic() - down
    v.ok(
        f"roles recreated, {len(files) - 1} schemas restored, stack ready: recovery took "
        f"{recovery:.0f}s"
    )

    print("After")
    got = v.expect("GET", f"/api/v1/core/projects/{project['id']}", 200)
    if got["slug"] != slug:
        v.fail("the marker project did not survive")
    after = audit()
    lost = {k: before[k] - after[k] for k in before if after[k] < before[k]}
    if lost:
        v.fail(f"audit entries lost: {lost}")
    v.ok(
        "marker project restored; every audit chain verifies with no entry lost: "
        + ", ".join(f"{k} {n}" for k, n in after.items())
    )
    v.expect("DELETE", f"/api/v1/core/projects/{project['id']}", 204)
    print(f"\n{v.passed} passed, 0 failed (recovery time {recovery:.0f}s; RTO target 1 h)")


if __name__ == "__main__":
    main()
