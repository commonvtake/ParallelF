#!/usr/bin/env python3
"""Keeps docs/security/threat-verification.md honest, and runs the static
checks it cites.

    python3 scripts/ci/check_threats.py

Fails when:
- a threat of the model (1..25) is missing or has an unknown status;
- an Evidence reference `path::name` points at a file that does not exist,
  or at a name that does not appear in it;
- a status other than Open has no evidence;
- no_shell_interpolation: non-test Go code starts a shell with -c
  (threat #8: commands are argv only);
- compose_binds_loopback: a Compose service publishes a port on anything
  but 127.0.0.1 (threat #24).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DOC = ROOT / "docs/security/threat-verification.md"
THREATS = 25
STATUSES = {"Verified", "Partial", "Adapted", "Open"}
problems: list[str] = []


def check_document() -> dict[str, int]:
    rows: dict[int, tuple[str, str]] = {}
    for line in DOC.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 5 and cells[0].isdigit():
            rows[int(cells[0])] = (cells[2], cells[3])
    counts: dict[str, int] = {}
    for n in range(1, THREATS + 1):
        if n not in rows:
            problems.append(f"threat #{n} is missing")
            continue
        status, evidence = rows[n]
        counts[status] = counts.get(status, 0) + 1
        if status not in STATUSES:
            problems.append(f"threat #{n}: unknown status {status!r}")
        refs = re.findall(r"`([^`]+)`", evidence)
        if status != "Open" and not refs:
            problems.append(f"threat #{n}: {status} without evidence")
        for ref in refs:
            path, _, name = ref.partition("::")
            file = ROOT / path
            if not file.is_file():
                problems.append(f"threat #{n}: {path} does not exist")
            elif name and name not in file.read_text(encoding="utf-8"):
                problems.append(f"threat #{n}: {name!r} not found in {path}")
    return counts


def no_shell_interpolation() -> None:
    shell = re.compile(r'exec\.Command(?:Context)?\([^)]*"(?:/bin/)?(?:ba)?sh",\s*"-c"')
    for file in ROOT.glob("**/*.go"):
        if file.name.endswith("_test.go") or "node_modules" in file.parts:
            continue
        for i, line in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
            if shell.search(line):
                problems.append(f"{file.relative_to(ROOT)}:{i}: shell with -c (use argv)")


def compose_binds_loopback() -> None:
    compose = yaml.safe_load((ROOT / "deploy/compose/compose.yaml").read_text(encoding="utf-8"))
    published = 0
    for name, service in compose["services"].items():
        for port in service.get("ports", []):
            published += 1
            if not str(port).startswith("127.0.0.1:"):
                problems.append(f"compose service {name} publishes {port} beyond loopback")
    if published == 0:
        problems.append("compose publishes no ports at all; the check is reading the wrong file")


def main() -> None:
    counts = check_document()
    no_shell_interpolation()
    compose_binds_loopback()
    if problems:
        print("\n".join(f"FAIL  {p}" for p in problems))
        sys.exit(1)
    summary = ", ".join(f"{counts.get(s, 0)} {s.lower()}" for s in sorted(STATUSES))
    print(f"threat verification: {THREATS} threats ({summary}); every reference resolves")
    print("no shell interpolation in Go; every published Compose port binds 127.0.0.1")


if __name__ == "__main__":
    main()
