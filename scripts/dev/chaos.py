#!/usr/bin/env python3
"""Chaos checks: fail the parts the platform depends on, mid-operation, and
prove it converges without losing or duplicating anything.

    make chaos                # RUNS=3 repeats every scenario (default 1)

Needs the full stack with a READY compute node (`make up`, `make agent-install`)
and sudo, like `make verify-cloud`. Each scenario has the same acceptance
(roadmap M16 #4): the platform converges within two minutes, every write the
API acknowledged survives, nothing is duplicated, and every audit chain still
verifies.

1. PostgreSQL restart under writes: two writers create projects and enrol
   VPN devices while PostgreSQL restarts. Failed requests are retried with
   the same identity, so a write that committed before its answer was lost
   shows up as 409, never as a second row.
2. pf-cloudd killed (SIGKILL) while the agent is creating a VM (its instance
   directory exists on the host): the VM still reaches RUNNING and exactly
   one libvirt domain exists for it.
3. The node agent itself restarted at the same point: the half-created VM
   is resumed, reaches RUNNING, and exactly one domain exists.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import urllib.error
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_cloud as vc
import vpnclient

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "--env-file", ".env", "-f", "deploy/compose/compose.yaml"]
AUDITED = ["cloud", "vpn", "network", "lab", "ai"]
CONVERGE_S = 120.0
RUNS = int(os.environ.get("RUNS", "1"))


def sh(*cmd: str, sudo: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    argv = ["sudo", "-n", *cmd] if sudo and os.geteuid() != 0 else list(cmd)
    out = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
    if check and out.returncode != 0:
        vc.fail(f"{' '.join(cmd[:5])} failed: {out.stderr.strip()[-800:]}")
    return out


class API(vc.API):
    """verify_cloud's client, but a refused connection is an answer (code 0)."""

    def call(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        try:
            return super().call(method, path, body)
        except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError) as e:
            return 0, str(e)


def audit(api: API) -> dict[str, int]:
    chains = {}
    for svc in AUDITED:
        body = api.expect("GET", f"/api/v1/{svc}/audit/verify", 200)
        if not body["valid"]:
            vc.fail(f"{svc} audit chain broken at entry {body.get('first_invalid_seq')}")
        chains[svc] = body["entries"]
    return chains


def until(api: API, check: Any, what: str, timeout: float = CONVERGE_S) -> float:
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if check():
            return time.monotonic() - started
        time.sleep(1)
    vc.fail(f"{what} did not happen within {timeout:.0f}s")


def stack_healthy() -> bool:
    return sh("scripts/dev/wait-for-stack.sh", check=False).returncode == 0


# --- 1. PostgreSQL restart under writes ---------------------------------------


@dataclass
class Writes:
    projects: dict[str, str] = field(default_factory=dict)  # slug -> id
    devices: dict[str, str] = field(default_factory=dict)  # public key -> id
    errors: int = 0
    replays: int = 0  # retries answered 409: committed, answer lost
    after_restart: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)


def project_writer(api: API, run: str, writes: Writes, stop: threading.Event) -> None:
    i = 0
    while not stop.is_set():
        slug = f"chaos-{run}-{i:04d}"
        while not stop.is_set():
            code, out = api.call(
                "POST", "/api/v1/core/projects", {"slug": slug, "name": "Chaos write"}
            )
            if code == 201:
                with writes.lock:
                    writes.projects[slug] = out["id"]
                    writes.after_restart += 1
                break
            if code == 409:  # an earlier attempt committed; its answer was lost
                with writes.lock:
                    writes.replays += 1
                    writes.projects[slug] = ""
                break
            with writes.lock:
                writes.errors += 1
            time.sleep(0.2)
        i += 1
        time.sleep(0.1)


def device_writer(api: API, run: str, writes: Writes, stop: threading.Event) -> None:
    i = 0
    while not stop.is_set():
        _, public = vpnclient.generate_keys()
        name = f"chaos-{run}-{i:04d}"
        while not stop.is_set():
            code, out = api.call(
                "POST", "/api/v1/vpn/devices", {"name": name, "public_key": public}
            )
            if code == 201:
                with writes.lock:
                    writes.devices[public] = out["device"]["id"]
                break
            if code == 409:
                with writes.lock:
                    writes.replays += 1
                    writes.devices[public] = ""
                break
            with writes.lock:
                writes.errors += 1
            time.sleep(0.2)
        i += 1
        time.sleep(0.5)


def all_projects(api: API) -> list[dict[str, Any]]:
    items, cursor = [], ""
    while True:
        page = api.expect("GET", f"/api/v1/core/projects?limit=200&cursor={cursor}", 200)
        items += page["items"]
        cursor = page.get("next_cursor", "")
        if not cursor:
            return items


def postgres_restart(api: API, run: str) -> None:
    print("PostgreSQL restart under writes")
    before = audit(api)
    writes, stop = Writes(), threading.Event()
    writers = [
        threading.Thread(target=project_writer, args=(api, run, writes, stop), daemon=True),
        threading.Thread(target=device_writer, args=(api, run, writes, stop), daemon=True),
    ]
    for t in writers:
        t.start()
    time.sleep(3)
    with writes.lock:
        acked_before = len(writes.projects) + len(writes.devices)
    restarted = time.monotonic()
    sh(*COMPOSE, "restart", "--timeout", "5", "postgres")
    with writes.lock:
        writes.after_restart = 0

    def writing_again() -> bool:
        with writes.lock:
            return writes.after_restart >= 5

    converged = until(api, writing_again, "five acknowledged writes after the restart")
    stop.set()
    for t in writers:
        t.join(timeout=30)
    total = time.monotonic() - restarted
    vc.ok(
        f"writes resumed {converged:.1f}s after PostgreSQL came back ({total:.1f}s including "
        f"the restart); {acked_before} acknowledged before, {writes.errors} failed attempts "
        f"retried, {writes.replays} committed-but-unanswered writes caught as 409"
    )
    if not stack_healthy():
        vc.fail("not every service is healthy after the restart")
    vc.ok("every service reports healthy again (connection pools recovered)")

    projects = all_projects(api)
    seen: dict[str, int] = {}
    for p in projects:
        if p["slug"].startswith(f"chaos-{run}-"):
            seen[p["slug"]] = seen.get(p["slug"], 0) + 1
    missing = [s for s in writes.projects if s not in seen]
    doubled = [s for s, n in seen.items() if n > 1]
    unacked = [s for s in seen if s not in writes.projects]
    if missing or doubled:
        vc.fail(f"projects lost {missing} or duplicated {doubled}")
    for pid in writes.projects.values():
        if pid:
            api.expect("GET", f"/api/v1/core/projects/{pid}", 200)
    vc.ok(
        f"all {len(writes.projects)} acknowledged projects exist exactly once "
        f"({len(unacked)} unanswered attempts committed and are visible)"
    )

    devices = api.expect("GET", "/api/v1/vpn/devices", 200)["items"]
    keys: dict[str, int] = {}
    for d in devices:
        keys[d["public_key"]] = keys.get(d["public_key"], 0) + 1
    missing = [k for k in writes.devices if k not in keys]
    doubled = [k for k in writes.devices if keys.get(k, 0) > 1]
    if missing or doubled:
        vc.fail(f"devices lost {len(missing)} or duplicated {len(doubled)}")
    vc.ok(f"all {len(writes.devices)} acknowledged VPN enrolments exist exactly once")

    after = audit(api)
    if after["vpn"] - before["vpn"] < len([d for d in writes.devices.values() if d]):
        vc.fail(f"vpn audit grew by {after['vpn'] - before['vpn']}, fewer than the enrolments")
    vc.ok("every audit chain verifies: " + ", ".join(f"{k} {n}" for k, n in after.items()))

    for d in devices:
        if d["name"].startswith(f"chaos-{run}-"):
            api.call("DELETE", f"/api/v1/vpn/devices/{d['id']}?confirm={d['name']}")
    for p in projects:
        if p["slug"].startswith(f"chaos-{run}-"):
            api.call("DELETE", f"/api/v1/core/projects/{p['id']}")


# --- 2 and 3. Control plane and agent failures mid-provision -----------------


def workload(api: API, project_id: str, network_id: str, name: str, template: str) -> Any:
    return api.expect(
        "POST",
        "/api/v1/cloud/workloads",
        201,
        {"project_id": project_id, "name": name, "template": template, "network_id": network_id},
    )


def state(api: API, workload_id: str) -> str:
    code, w = api.call("GET", f"/api/v1/cloud/workloads/{workload_id}")
    if code == 200 and w["state"] == "ERROR":
        vc.fail(f"workload failed: {w['status_message']}")
    return str(w["state"]) if code == 200 else f"HTTP {code}"


INSTANCES = os.environ.get("PF_AGENT_DATA_DIR", "/var/lib/parallelf/cloud") + "/instances"


def domains(workload_id: str) -> int:
    listed = sh("virsh", "-c", "qemu:///system", "list", "--all", "--name", sudo=True).stdout
    return listed.split().count(f"pf-{workload_id}")


def agent_creating(api: API, workload_id: str) -> str:
    """Wait until the agent has started creating the VM on the host (its
    instance directory exists), so the failure lands mid-provision. Returns
    how far it had got."""
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if sh("test", "-d", f"{INSTANCES}/{workload_id}", sudo=True, check=False).returncode == 0:
            if domains(workload_id) == 0:
                return "preparing its disk and seed (no domain yet)"
            running = (
                "running"
                in sh(
                    "virsh",
                    "-c",
                    "qemu:///system",
                    "domstate",
                    f"pf-{workload_id}",
                    sudo=True,
                    check=False,
                ).stdout
            )
            return "already running" if running else "domain defined, not started"
        state(api, workload_id)  # fails fast on ERROR
        time.sleep(0.1)
    vc.fail("the agent never started creating the VM")


def exactly_one_domain(workload_id: str) -> None:
    count = domains(workload_id)
    if count != 1:
        vc.fail(f"{count} libvirt domains for the VM, expected exactly one")
    vc.ok("exactly one libvirt domain exists for it")


def cloudd_killed(api: API, project_id: str, network_id: str, run: str) -> None:
    print("pf-cloudd killed while the agent provisions a VM")
    vm = workload(api, project_id, network_id, f"chaos-vm-{run}", "cirros")
    stage = agent_creating(api, vm["id"])
    sh(*COMPOSE, "kill", "--signal", "SIGKILL", "cloud")
    sh(*COMPOSE, "start", "cloud")
    took = until(api, lambda: state(api, vm["id"]) == "RUNNING", "the VM reaching RUNNING")
    vc.ok(f"SIGKILL while the agent was {stage}; RUNNING {took:.0f}s after pf-cloudd restarted")
    exactly_one_domain(vm["id"])
    delete(api, vm)


def agent_restarted(api: API, project_id: str, network_id: str, run: str) -> None:
    print("Node agent restarted while it provisions a VM")
    vm = workload(api, project_id, network_id, f"chaos-vm2-{run}", "cirros")
    stage = agent_creating(api, vm["id"])
    sh("systemctl", "restart", "pf-node-agent", sudo=True)
    took = until(api, lambda: state(api, vm["id"]) == "RUNNING", "the VM reaching RUNNING")
    vc.ok(f"agent restarted while it was {stage}; RUNNING {took:.0f}s later")
    exactly_one_domain(vm["id"])
    delete(api, vm)


def delete(api: API, w: dict[str, Any]) -> None:
    api.expect("DELETE", f"/api/v1/cloud/workloads/{w['id']}?confirm={w['name']}", 202)
    until(api, lambda: state(api, w["id"]) in ("DELETED", "HTTP 404"), "deletion", 180)


def main() -> None:
    api = API()
    for n in range(RUNS):
        run = f"{int(time.time()) % 100000:05d}"
        if RUNS > 1:
            print(f"\nRun {n + 1} of {RUNS}")
        postgres_restart(api, run)
        if not any(
            node["status"] == "READY" and node["kvm"]
            for node in api.expect("GET", "/api/v1/cloud/nodes", 200)["items"]
        ):
            vc.fail("no READY node with KVM; start the agent with `make agent-install`")
        project = api.expect(
            "POST", "/api/v1/core/projects", 201, {"slug": f"chaos-cloud-{run}", "name": "Chaos"}
        )
        network = api.expect(
            "POST",
            "/api/v1/cloud/networks",
            201,
            {
                "project_id": project["id"],
                "name": f"chaos-net-{run}",
                "kind": "nat",
                "cidr": vc.free_cidr(),
            },
        )
        try:
            cloudd_killed(api, project["id"], network["id"], run)
            agent_restarted(api, project["id"], network["id"], run)
        finally:
            api.call("DELETE", f"/api/v1/cloud/networks/{network['id']}?confirm={network['name']}")
            api.call("DELETE", f"/api/v1/core/projects/{project['id']}")
        chains = audit(api)
        vc.ok(
            "audit chains verify after the run: " + ", ".join(f"{k} {n}" for k, n in chains.items())
        )
    print(f"\n{vc.passed} passed, 0 failed")


if __name__ == "__main__":
    main()
