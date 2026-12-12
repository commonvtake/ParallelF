#!/usr/bin/env python3
"""Peak memory of the running platform (the 16 GB host budget).

    python3 scripts/ci/ram_sampler.py run --out ram.json &   # samples every 5 s
    python3 scripts/ci/ram_sampler.py report ram.json         # prints the peaks

Records, at every sample, the host's used memory (MemTotal - MemAvailable,
which includes VMs, the page cache it cannot drop and everything else on
the machine) and each container's usage from `docker stats`, and keeps the
peaks. `report` prints them and fails if the platform's containers ever
used more than PF_RAM_BUDGET_MIB (default 8192: half the 16 GB host,
leaving the rest for VMs and the OS).
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

UNITS = {
    "B": 1 / 2**20,
    "KiB": 1 / 2**10,
    "MiB": 1,
    "GiB": 2**10,
    "kB": 1e3 / 2**20,
    "MB": 1e6 / 2**20,
    "GB": 1e9 / 2**20,
}


def mib(text: str) -> float:
    m = re.match(r"([\d.]+)\s*([A-Za-z]+)", text.strip())
    return float(m.group(1)) * UNITS.get(m.group(2), 1) if m else 0.0


def host_used_mib() -> float:
    info = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        info[key] = int(value.split()[0]) / 1024
    return info["MemTotal"] - info["MemAvailable"]


def sample() -> dict[str, float]:
    out = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"],
        capture_output=True,
        text=True,
        timeout=60,
    ).stdout
    usage = {}
    for line in out.splitlines():
        name, _, mem = line.partition("\t")
        usage[name] = mib(mem.split("/")[0])
    return usage


def run(out: Path) -> None:
    host_peak, total_peak, samples = 0.0, 0.0, 0
    containers: dict[str, float] = {}
    stop = False

    def finish(*_: object) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, finish)
    signal.signal(signal.SIGINT, finish)
    while not stop:
        try:
            usage = sample()
        except (subprocess.SubprocessError, OSError):
            usage = {}
        total = sum(usage.values())
        samples += 1
        host_peak = max(host_peak, host_used_mib())
        total_peak = max(total_peak, total)
        for name, value in usage.items():
            containers[name] = max(containers.get(name, 0.0), value)
        peaks = {
            "samples": samples,
            "host_used_mib": host_peak,
            "containers_total_mib": total_peak,
            "containers": containers,
        }
        out.write_text(json.dumps(peaks, indent=2))
        for _ in range(5):
            if stop:
                break
            time.sleep(1)


def report(path: Path) -> None:
    peaks = json.loads(path.read_text())
    budget = float(os.environ.get("PF_RAM_BUDGET_MIB", "8192"))
    print(f"{peaks['samples']} samples")
    print(
        f"peak host memory in use:     {peaks['host_used_mib']:8.0f} MiB (everything on the host)"
    )
    total = peaks["containers_total_mib"]
    print(f"peak platform containers:    {total:8.0f} MiB (budget {budget:.0f})")
    for name, value in sorted(peaks["containers"].items(), key=lambda kv: -kv[1]):
        print(f"  {name:40} {value:8.0f} MiB")
    if peaks["containers_total_mib"] > budget:
        print("FAIL  the platform's containers exceeded the memory budget")
        sys.exit(1)


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "run":
        run(Path(sys.argv[sys.argv.index("--out") + 1]))
    elif len(sys.argv) == 3 and sys.argv[1] == "report":
        report(Path(sys.argv[2]))
    else:
        sys.exit(__doc__)
