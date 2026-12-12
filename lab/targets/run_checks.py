#!/usr/bin/env python3
"""Builds every educational target in the mitigation matrix and runs its
exploit-checks.

    python3 lab/targets/run_checks.py --out results/

Each check proves a condition (a sanitizer report, an abort, a controlled
rejection), never a payload. CI runs this inside a container started with
``--network none`` (see lab/targets/Dockerfile and docs/lab.md).

Required checks (they decide the exit status), per target:
  1. the vulnerable sanitizer build reports the bug on the trigger input;
  2. the fixed sanitizer build rejects the same input cleanly;
  3. both builds handle the benign input and produce the expected output.
Target-specific checks add an authorization test, a TCP round trip and a
fuzzing run. The mitigation matrix (what each compiler hardening level
does with the trigger) is recorded but never fails the run.
"""

from __future__ import annotations

import argparse
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

# The mitigation matrix. "asan" is also used for the required checks.
VARIANTS: dict[str, list[str]] = {
    "none": [
        "-O0",
        "-fno-stack-protector",
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
        "-no-pie",
        "-Wno-format-security",
    ],
    "default": ["-O2", "-Wno-format-security"],
    "hardened": [
        "-O2",
        "-fstack-protector-strong",
        "-D_FORTIFY_SOURCE=3",
        "-fstack-clash-protection",
        "-fPIE",
        "-pie",
        "-Wl,-z,relro,-z,now",
        "-Wformat",
        "-Werror=format-security",
    ],
    "asan": [
        "-O1",
        "-g",
        "-fno-omit-frame-pointer",
        "-U_FORTIFY_SOURCE",
        "-D_FORTIFY_SOURCE=0",
        "-fsanitize=address,undefined",
        "-fno-sanitize-recover=undefined",
        "-Wno-format-security",
    ],
}
SANITIZER_MARKERS = ("ERROR: AddressSanitizer", "runtime error:", "ERROR: LeakSanitizer")
TIMEOUT_S = 20


@dataclass
class Result:
    target: str
    checks: list[dict[str, Any]] = field(default_factory=list)
    matrix: dict[str, str] = field(default_factory=dict)

    def check(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append({"name": name, "ok": ok, "detail": detail})
        print(f"  {'PASS' if ok else 'FAIL'}  {name}: {detail}")

    @property
    def ok(self) -> bool:
        return all(c["ok"] for c in self.checks)


def build(src: Path, variant: str, out: Path, extra: list[str] | None = None) -> tuple[bool, str]:
    cmd = [
        "gcc",
        "-std=c11",
        "-D_DEFAULT_SOURCE",
        *VARIANTS[variant],
        *(extra or []),
        str(src),
        "-o",
        str(out),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return proc.returncode == 0, proc.stderr.strip()


@dataclass
class Run:
    code: int
    stdout: str
    stderr: str

    @property
    def sanitizer(self) -> bool:
        return any(m in self.stderr for m in SANITIZER_MARKERS)


def run(binary: Path, stdin: bytes, env: dict[str, str] | None = None) -> Run:
    environment = {
        "PATH": "/usr/bin:/bin",
        "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=0",
        "UBSAN_OPTIONS": "print_stacktrace=1",
        **(env or {}),
    }
    try:
        proc = subprocess.run(
            [str(binary)],
            input=stdin,
            capture_output=True,
            timeout=TIMEOUT_S,
            env=environment,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return Run(-999, "", "timeout")
    return Run(
        proc.returncode, proc.stdout.decode(errors="replace"), proc.stderr.decode(errors="replace")
    )


def classify(r: Run) -> str:
    if r.sanitizer:
        return "detected by sanitizer"
    if "stack smashing detected" in r.stderr:
        return "stopped by stack canary"
    if "buffer overflow detected" in r.stderr or "%n in writable segment" in r.stderr:
        return "stopped by FORTIFY_SOURCE"
    if r.code < 0:
        return f"crashed (signal {-r.code})"
    if r.code == -999:
        return "hung"
    return f"no visible effect (exit {r.code})"


def check_target(directory: Path, work: Path) -> Result:
    meta = json.loads((directory / "target.json").read_text())
    tid = meta["id"]
    res = Result(tid)
    print(f"{tid}: {meta['title']} ({', '.join(meta['cwe'])})")
    ec = directory / "exploit-check"
    trigger_file = next(ec.glob("trigger.*"))
    benign_file = next(ec.glob("benign.*"))
    trigger, benign = trigger_file.read_bytes(), benign_file.read_bytes()

    binaries: dict[tuple[str, str], Path] = {}
    for version in ("vuln", "fixed"):
        for variant in VARIANTS:
            out = work / f"{tid}-{version}-{variant}"
            ok, err = build(directory / version / "target.c", variant, out)
            if ok:
                binaries[(version, variant)] = out
            elif version == "vuln" and variant != "asan":
                res.matrix[variant] = (
                    "rejected at compile time" if "format" in err else "build failed"
                )
            else:
                res.check(
                    f"build {version}/{variant}", False, err.splitlines()[-1] if err else "failed"
                )
    vuln, fixed = binaries.get(("vuln", "asan")), binaries.get(("fixed", "asan"))
    if vuln is None or fixed is None:
        return res

    # 1. The bug is real.
    r = run(vuln, trigger)
    if "leak_check" in meta:
        leaked = "0x" in r.stdout and meta["leak_check"] not in r.stdout
        res.check(
            "vulnerable build discloses memory",
            leaked,
            "conversion specifiers were interpreted: " + r.stdout.strip()[:80],
        )
    else:
        first = next(
            (line for line in r.stderr.splitlines() if any(m in line for m in SANITIZER_MARKERS)),
            "",
        )
        res.check(
            "vulnerable build: sanitizer reports the bug",
            r.sanitizer and r.code != 0,
            first.strip()[:120],
        )

    # 2. The fix holds.
    r = run(fixed, trigger)
    if "leak_check" in meta:
        res.check(
            "fixed build prints the message literally",
            meta["leak_check"] in r.stdout and not r.sanitizer,
            r.stdout.strip()[:80],
        )
    else:
        rejected = meta["fixed_rejects"] in (r.stdout + r.stderr)
        res.check(
            "fixed build rejects the input cleanly",
            rejected and not r.sanitizer,
            f"exit {r.code}, '{meta['fixed_rejects']}'"
            if rejected
            else (r.stdout + r.stderr)[:120],
        )

    # 3. Neither breaks normal use.
    for version, binary in (("vulnerable", vuln), ("fixed", fixed)):
        r = run(binary, benign)
        good = meta["benign_output"] in r.stdout and not r.sanitizer and r.code == 0
        res.check(
            f"{version} build handles benign input",
            good,
            r.stdout.strip().splitlines()[-1][:80] if r.stdout.strip() else r.stderr[:80],
        )

    if "unauthorized" in meta:
        u = meta["unauthorized"]
        data = (ec / u["input"]).read_bytes()
        rv, rf = run(vuln, data), run(fixed, data)
        res.check(
            "vulnerable build performs an unauthorized admin action",
            u["vulnerable_output"] in rv.stdout,
            u["vulnerable_output"],
        )
        res.check(
            "fixed build refuses it",
            u["fixed_output"] in rf.stdout and u["vulnerable_output"] not in rf.stdout,
            u["fixed_output"],
        )

    if meta.get("tcp"):
        res.check(
            "fixed build serves a TCP client on loopback",
            tcp_round_trip(fixed, benign, meta["benign_output"]),
            "127.0.0.1 only",
        )

    if meta.get("fuzz"):
        fuzz(directory, work, res)

    for variant in ("none", "default", "hardened"):
        if variant in res.matrix:
            continue
        res.matrix[variant] = classify(run(binaries[("vuln", variant)], trigger))
    res.matrix["asan"] = (
        classify(run(vuln, trigger))
        if "leak_check" not in meta
        else "not detected (no sanitizer covers format strings)"
    )
    res.matrix["fixed"] = "safe" if res.ok else "see checks"
    print("  matrix: " + "; ".join(f"{k}: {v}" for k, v in res.matrix.items()))
    return res


def tcp_round_trip(binary: Path, data: bytes, expected: str) -> bool:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        [str(binary), "--serve", str(port)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
    )
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                conn = socket.create_connection(("127.0.0.1", port), timeout=2)
                break
            except OSError:
                if time.monotonic() > deadline:
                    return False
                time.sleep(0.05)
        with conn:
            conn.sendall(data)
            conn.shutdown(socket.SHUT_WR)
            reply = b""
            while chunk := conn.recv(4096):
                reply += chunk
        return expected in reply.decode(errors="replace")
    finally:
        proc.wait(timeout=5)


def fuzz(directory: Path, work: Path, res: Result) -> None:
    if shutil.which("clang") is None:
        res.check("fuzzing", False, "clang is not installed")
        return
    for version, must_crash in (("vuln", True), ("fixed", False)):
        out = work / f"{directory.name}-fuzz-{version}"
        proc = subprocess.run(
            [
                "clang",
                "-g",
                "-O1",
                "-DPF_FUZZ",
                "-fsanitize=fuzzer,address",
                str(directory / "fuzz.c"),
                str(directory / version / "target.c"),
                "-o",
                str(out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            res.check(
                f"build fuzz harness ({version})", False, proc.stderr.strip().splitlines()[-1]
            )
            return
        corpus = work / f"corpus-{version}"
        corpus.mkdir(exist_ok=True)
        runs = "200000" if must_crash else "50000"
        fp = subprocess.run(
            [
                str(out),
                f"-runs={runs}",
                "-max_len=2048",
                "-seed=1",
                f"-artifact_prefix={work}/",
                str(corpus),
            ],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
            cwd=work,
        )
        crashed = fp.returncode != 0 and "ERROR: AddressSanitizer" in fp.stderr
        if must_crash:
            res.check(
                "libFuzzer finds the overflow in the vulnerable build",
                crashed,
                "crash found" if crashed else "no crash within the run budget",
            )
        else:
            res.check(
                f"libFuzzer: no crash in the fixed build ({runs} runs)",
                fp.returncode == 0,
                f"exit {fp.returncode}",
            )


def write_report(results: list[Result], out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    data = [
        {"target": r.target, "ok": r.ok, "checks": r.checks, "matrix": r.matrix} for r in results
    ]
    (out / "results.json").write_text(json.dumps(data, indent=2) + "\n")
    lines = [
        "| Target | no mitigations | distro defaults | hardened | ASan + UBSan | fixed build |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        m = r.matrix
        cells = [m.get(k, "") for k in ("none", "default", "hardened", "asan", "fixed")]
        lines.append(f"| `{r.target}` | " + " | ".join(cells) + " |")
    (out / "mitigation-matrix.md").write_text("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("lab-results"))
    parser.add_argument("targets", nargs="*")
    args = parser.parse_args()
    dirs = sorted(
        d
        for d in HERE.iterdir()
        if (d / "target.json").exists() and (not args.targets or d.name in args.targets)
    )
    gcc = subprocess.run(
        ["gcc", "--version"], capture_output=True, text=True, check=True
    ).stdout.splitlines()[0]
    print(f"compiler: {gcc}")
    with tempfile.TemporaryDirectory() as tmp:
        results = [check_target(d, Path(tmp)) for d in dirs]
    write_report(results, args.out)
    passed = sum(c["ok"] for r in results for c in r.checks)
    failed = sum(not c["ok"] for r in results for c in r.checks)
    print(f"\n{passed} passed, {failed} failed ({len(results)} targets)")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
