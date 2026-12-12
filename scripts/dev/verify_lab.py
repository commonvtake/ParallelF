#!/usr/bin/env python3
"""End-to-end check of the ParallelF Security Lab.

    make verify-lab

Needs the stack (`make up`), a compute host (`make agent-install`) and the
network sensor (`make ng-sensor-install`); reading the VM console needs
sudo. Uses only the standard library.

It starts a lab environment and follows it until pf-labd has proven its
isolation: the probe VM deliberately tries to leave its lab network, and
the verdict comes from what the NetGuard sensor on the host saw. Then it
records an experiment with a finding on an educational target, destroys
the environment, and checks the audit chain.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_vpn as v

AGENT_DATA_DIR = Path("/var/lib/parallelf/cloud")
READY_TIMEOUT_S = 900.0


def wait_state(
    env_id: str, states: set[str], timeout: float
) -> tuple[dict[str, Any], float, list[str]]:
    start = time.monotonic()
    seen: list[str] = []
    env: dict[str, Any] = {}
    while time.monotonic() - start < timeout:
        env = v.expect("GET", f"/api/v1/lab/environments/{env_id}", 200)
        if not seen or seen[-1] != env["state"]:
            seen.append(env["state"])
            print(
                f"        {time.monotonic() - start:6.1f}s  {env['state']}: {env['status_message']}"
            )
        if env["state"] in states:
            return env, time.monotonic() - start, seen
        time.sleep(5)
    v.fail(
        f"environment did not reach {sorted(states)} within {timeout:.0f}s "
        f"(last {env.get('state')})"
    )


def console(workload_id: str) -> str:
    log = AGENT_DATA_DIR / "instances" / workload_id / "console.log"
    # errors="replace": the guest may be mid-way through a multi-byte character.
    out = subprocess.run(
        ["sudo", "cat", str(log)], capture_output=True, text=True, errors="replace", check=False
    )
    return out.stdout


def main() -> None:
    print("Prerequisites")
    sensors = v.expect("GET", "/api/v1/network/sensors", 200)["items"]
    if not any(s["status"] == "reporting" and not s["engine_error"] for s in sensors):
        v.fail("no healthy NetGuard sensor; install it with `make ng-sensor-install`")
    v.ok("a NetGuard sensor is reporting: lab environments may start")
    name = f"vl{int(time.time()) % 1000000:06d}"
    project = v.expect(
        "POST", "/api/v1/core/projects", 201, {"slug": f"lab-check-{name}", "name": "Lab check"}
    )
    targets = v.expect("GET", "/api/v1/lab/targets", 200)["items"]
    v.ok(
        f"{len(targets)} educational targets in the catalogue, "
        "each pinned by the SHA-256 of its sources"
    )

    print("Environment")
    env = v.expect(
        "POST",
        "/api/v1/lab/environments",
        202,
        {"name": name, "project_id": project["id"], "ttl_seconds": 1800},
    )
    env, elapsed, states = wait_state(env["id"], {"READY", "FAILED", "DESTROYED"}, READY_TIMEOUT_S)
    if env["state"] != "READY":
        v.fail(f"environment ended {env['state']}: {env.get('failure') or env['status_message']}")
    v.ok(f"READY after {elapsed:.0f}s via {' → '.join(states)}")
    vm = env["workloads"][0]

    print("Isolation")
    for check in env["isolation"]["checks"]:
        if not check["passed"]:
            v.fail(f"{check['probe']}: {check['detail']}")
        v.ok(f"{check['probe']}: {check['detail']}")
    network = v.expect("GET", f"/api/v1/cloud/networks/{env['network_id']}", 200)
    if network["kind"] != "lab":
        v.fail(f"the environment's network is {network['kind']}, not lab")
    workload = v.expect("GET", f"/api/v1/cloud/workloads/{vm['id']}", 200)
    if not workload.get("expires_at"):
        v.fail("the lab VM has no Cloud lifetime (backstop)")
    v.ok(
        f"network {env['cidr']} is a lab network; the VM ends by {workload['expires_at']} "
        "even without pf-labd"
    )
    addresses = subprocess.run(
        ["ip", "-4", "-o", "addr", "show", "dev", network["bridge_name"]],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    if "inet " in addresses:
        v.fail(f"the lab bridge has a host address: {addresses}")
    v.ok(f"bridge {network['bridge_name']} has no host address")
    # READY comes after the first round of attempts; the probe repeats them
    # twice more before it prints its marker.
    waited = v.until(
        lambda: "PF-LAB-PROBE-DONE" in console(vm["id"]), 180, "the probe's completion marker"
    )
    v.ok(f"the probe VM finished all its rounds (marker on its console {waited:.0f}s later)")
    query = f"/api/v1/network/alerts?ip={vm['ip']}&detector=ng.lab_egress_attempt&limit=50"

    def none_open() -> bool:
        return not v.expect("GET", query + "&status=open", 200)["items"]

    v.until(none_open, 60, "pf-labd closing the probe's alerts")
    alerts = v.expect("GET", query, 200)["items"]
    expected = [a for a in alerts if "isolation self-test" in a.get("status_reason", "")]
    if (
        not alerts
        or len(expected) != len(alerts)
        or any(a["severity"] != "critical" for a in alerts)
    ):
        v.fail(f"expected only critical lab-egress alerts closed as the self-test, got {alerts}")
    v.ok(
        f"NetGuard raised {len(alerts)} critical lab-egress alerts; "
        "pf-labd closed each as the isolation self-test"
    )

    print("Research record")
    target = next(t for t in targets if t["id"] == "vt-01-stack")
    exp = v.expect(
        "POST",
        "/api/v1/lab/experiments",
        201,
        {
            "title": "Which mitigation stops vt-01?",
            "target_id": target["id"],
            "environment_id": env["id"],
            "technique": "mitigation-test",
            "hypothesis": "FORTIFY_SOURCE aborts the unbounded strcpy before the canary runs.",
            "method": "make lab-targets: run the trigger against every build of the matrix.",
        },
    )
    if exp["target_sha256"] != target["vuln_sha256"]:
        v.fail("the experiment does not pin the target's sources")
    finding = v.expect(
        "POST",
        f"/api/v1/lab/experiments/{exp['id']}/findings",
        201,
        {
            "title": "Unbounded strcpy of a config value",
            "cwe": "CWE-121",
            "severity": "high",
            "description": "The name value is copied into a 32-byte field without a length check.",
        },
    )
    v.expect(
        "PATCH",
        f"/api/v1/lab/findings/{finding['id']}",
        200,
        {
            "status": "mitigated",
            "mitigation": "Check the length and reject over-long values before copying.",
        },
    )
    done = v.expect(
        "PATCH",
        f"/api/v1/lab/findings/{finding['id']}",
        200,
        {
            "status": "verified",
            "verification": "vt-01-stack: the fixed build rejects the trigger (make lab-targets)",
        },
    )
    v.expect(
        "PATCH",
        f"/api/v1/lab/experiments/{exp['id']}",
        200,
        {
            "observations": "Distro defaults and hardened builds abort in __strcpy_chk.",
            "result": "FORTIFY_SOURCE stops it at the libc call; the fix is a bounds check.",
            "status": "concluded",
        },
    )
    v.ok(
        f"experiment concluded; finding {done['cwe']} open → mitigated → verified, "
        f"pinned to {target['vuln_sha256'][:12]}…"
    )

    print("Teardown")
    code, _ = v.call("DELETE", f"/api/v1/lab/environments/{env['id']}")
    if code != 428:
        v.fail(f"destroying without confirmation must answer 428, got {code}")
    v.expect("DELETE", f"/api/v1/lab/environments/{env['id']}?confirm={name}", 202)
    env, elapsed, _ = wait_state(env["id"], {"DESTROYED", "FAILED"}, 600)
    if env["state"] != "DESTROYED":
        v.fail(f"teardown ended {env['state']}: {env['status_message']}")
    code, gone = v.call("GET", f"/api/v1/cloud/workloads/{vm['id']}")
    if code == 200 and gone["state"] != "DELETED":
        v.fail(f"the VM is still {gone['state']}")
    v.ok(f"DESTROYED after {elapsed:.0f}s: VM and lab network removed")
    v.call("DELETE", f"/api/v1/core/projects/{project['id']}")

    print("Audit")
    a = v.expect("GET", "/api/v1/lab/audit/verify", 200)
    if not a["valid"]:
        v.fail(f"audit chain broken at {a.get('first_invalid_seq')}")
    v.ok(f"audit chain of {a['entries']} entries verifies")
    print(f"\n{v.passed} passed, 0 failed")


if __name__ == "__main__":
    main()
