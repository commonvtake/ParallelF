# Security Lab: educational targets

Small C programs written for this repository, each with a **vulnerable** and a **fixed** version, inputs that prove the bug, and an expected result for the fix. They exist to show which defence stops which class of bug. Read the [rules of engagement](../../docs/security/rules-of-engagement.md) first: these programs are built and run only in an isolated container (`make lab-targets`) or inside a lab environment, and the checks prove a condition (a sanitizer report, an abort, a rejection). There are no payloads.

| Target | Bug | CWE | The fix | Lesson |
|---|---|---|---|---|
| [`vt-01-stack`](vt-01-stack) | `strcpy` of a config value into a 32-byte field | CWE-121 | length checked before copying; over-long values rejected | FORTIFY_SOURCE catches the libc call; with no mitigations it is silent |
| [`vt-02-fmt`](vt-02-fmt) | log message used as the `printf` format | CWE-134 | `printf("%s", msg)` | `-Werror=format-security` rejects it at compile time; no sanitizer sees it at run time |
| [`vt-03-intovf`](vt-03-intovf) | `count * size` wraps in 32 bits, allocation too small | CWE-190, CWE-122 | `__builtin_mul_overflow` and an upper bound | the bug is in arithmetic, so only a size check fixes it |
| [`vt-04-uaf`](vt-04-uaf) | a closed session is freed but stays in the table | CWE-416 | one owner frees and clears the slot | no compiler hardening flag sees it; AddressSanitizer does |
| [`vt-05-proto`](vt-05-proto) | toy game-lobby service: admin command without authorization, client-chosen length copied into a 256-byte buffer | CWE-306, CWE-770, CWE-787 | server-side authorization from session state, length checked before reading | the server must decide; libFuzzer finds the overflow in seconds |

Each target directory has `vuln/target.c`, `fixed/target.c`, `exploit-check/` (a trigger input and a benign input) and `target.json` (what each check expects).

## Running

```sh
make lab-targets    # builds the toolchain image, then runs the checks with --network none
```

`lab/targets/run_checks.py` builds every program in four configurations and records what happens to the trigger input in each:

| Configuration | Flags |
|---|---|
| no mitigations | `-O0 -fno-stack-protector -D_FORTIFY_SOURCE=0 -no-pie` |
| distro defaults | `-O2` with Ubuntu's built-in defaults (stack protector, `_FORTIFY_SOURCE=3`, PIE) |
| hardened | `-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fstack-clash-protection -pie -Wl,-z,relro,-z,now -Werror=format-security` |
| ASan + UBSan | `-O1 -g -fsanitize=address,undefined` (FORTIFY off so the sanitizer reports first) |

Required checks, per target: the sanitizer build of the vulnerable version reports the bug (for `vt-02`, the output shows interpreted conversion specifiers); the fixed version rejects the same input cleanly; both handle the benign input. `vt-05` also checks the authorization fix, a TCP round trip on loopback, and a libFuzzer run that must find the overflow in the vulnerable version and nothing in the fixed one. The results land in `lab-results/results.json` and `lab-results/mitigation-matrix.md`; CI publishes the matrix in the job summary.
