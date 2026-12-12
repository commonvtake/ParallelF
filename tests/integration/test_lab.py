"""ParallelF Security Lab: the API contract, permissions and the research record.

Contract and permission tests always run. The environment test needs a
healthy NetGuard sensor and a compute node; it is skipped without them
unless ``PF_REQUIRE_NETGUARD_SENSOR=1`` (set in CI) turns that into a
failure. The full isolation proof (an environment reaching READY) is
``make verify-lab``.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

ContractCheck = Callable[[str, object], None]
ProjectFactory = Callable[..., dict[str, Any]]

LAB = "/api/v1/lab"
REQUIRE_SENSOR = os.environ.get("PF_REQUIRE_NETGUARD_SENSOR") == "1"
KEYCLOAK_URL = os.environ.get("PF_KEYCLOAK_URL", "http://localhost:8080")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def unique(prefix: str) -> str:
    return f"{prefix}-{os.urandom(3).hex()}"


def service_account_headers() -> dict[str, str]:
    """pf-labd's own identity: the client-credentials grant of parallelf-labd."""
    secret = os.environ.get("PF_LABD_CLIENT_SECRET", "")
    if not secret:
        pytest.fail(
            "PF_LABD_CLIENT_SECRET is not set; run `make test-integration`, which loads .env"
        )
    response = httpx.post(
        f"{KEYCLOAK_URL}/realms/parallelf/protocol/openid-connect/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "parallelf-labd",
            "client_secret": secret,
        },
        timeout=10,
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_lab_requires_authentication(gateway: httpx.Client) -> None:
    for path in (
        "/targets",
        "/environments",
        "/experiments",
        "/findings",
        "/audit",
        "/audit/verify",
    ):
        assert gateway.get(LAB + path).status_code == 401, path


def test_targets_are_pinned_by_digest(
    gateway: httpx.Client, viewer_headers: dict[str, str], contract: ContractCheck
) -> None:
    response = gateway.get(f"{LAB}/targets", headers=viewer_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    contract("LabTargetList", body)
    ids = [t["id"] for t in body["items"]]
    assert ids == ["vt-01-stack", "vt-02-fmt", "vt-03-intovf", "vt-04-uaf", "vt-05-proto"]
    for target in body["items"]:
        assert SHA256.match(target["vuln_sha256"]) and SHA256.match(target["fixed_sha256"]), target
        assert target["vuln_sha256"] != target["fixed_sha256"], target["id"]
        assert target["cwe"], target["id"]
    assert next(t for t in body["items"] if t["id"] == "vt-05-proto")["has_fuzzer"] is True


def test_viewer_reads_but_cannot_start_or_record(
    gateway: httpx.Client, viewer_headers: dict[str, str], make_project: ProjectFactory
) -> None:
    project = make_project()
    assert gateway.get(f"{LAB}/environments", headers=viewer_headers).status_code == 200
    assert gateway.get(f"{LAB}/findings", headers=viewer_headers).status_code == 200
    refused = gateway.post(
        f"{LAB}/environments",
        json={"name": unique("lab"), "project_id": project["id"]},
        headers=viewer_headers,
    )
    assert refused.status_code == 403, refused.text
    refused = gateway.post(
        f"{LAB}/experiments",
        json={"title": "x" * 5, "technique": "fuzzing", "hypothesis": "h" * 20, "method": "m" * 20},
        headers=viewer_headers,
    )
    assert refused.status_code == 403, refused.text
    assert gateway.get(f"{LAB}/audit", headers=viewer_headers).status_code == 403


def test_environment_input_is_validated(
    gateway: httpx.Client, owner_headers: dict[str, str], make_project: ProjectFactory
) -> None:
    project = make_project()
    cases: list[tuple[dict[str, Any], str]] = [
        ({"name": "Bad Name", "project_id": project["id"]}, "name"),
        ({"name": unique("lab"), "project_id": "not-a-uuid"}, "project_id"),
        ({"name": unique("lab"), "project_id": project["id"], "ttl_seconds": 60}, "ttl_seconds"),
        ({"name": unique("lab"), "project_id": project["id"], "ttl_seconds": 90000}, "ttl_seconds"),
        (
            {"name": unique("lab"), "project_id": project["id"], "profile": "open-internet"},
            "profile",
        ),
    ]
    for body, field in cases:
        response = gateway.post(f"{LAB}/environments", json=body, headers=owner_headers)
        assert response.status_code == 422, (body, response.text)
        assert field in {e["field"] for e in response.json()["errors"]}, (body, response.text)


def test_service_account_acts_on_lab_networks_only(
    gateway: httpx.Client, make_project: ProjectFactory
) -> None:
    """pf-labd's token can create and delete lab networks and nothing broader."""
    headers = service_account_headers()
    project = make_project()
    nat = gateway.post(
        "/api/v1/cloud/networks",
        json={
            "project_id": project["id"],
            "name": unique("sa-nat"),
            "kind": "nat",
            "cidr": "10.67.1.0/24",
        },
        headers=headers,
    )
    assert nat.status_code == 403, nat.text
    lab = gateway.post(
        "/api/v1/cloud/networks",
        json={
            "project_id": project["id"],
            "name": unique("sa-lab"),
            "kind": "lab",
            "cidr": "10.67.2.0/24",
        },
        headers=headers,
    )
    assert lab.status_code == 201, lab.text
    network = lab.json()
    deleted = gateway.delete(
        f"/api/v1/cloud/networks/{network['id']}",
        params={"confirm": network["name"]},
        headers=headers,
    )
    assert deleted.status_code in (200, 202, 204), deleted.text
    # Not a human: no lab or project management of its own.
    assert (
        gateway.post(
            "/api/v1/core/projects", json={"slug": unique("sa"), "name": "x"}, headers=headers
        ).status_code
        == 403
    )
    assert gateway.get(f"{LAB}/environments", headers=headers).status_code == 403


def test_research_record_lifecycle(
    gateway: httpx.Client, owner_headers: dict[str, str], contract: ContractCheck
) -> None:
    targets = gateway.get(f"{LAB}/targets", headers=owner_headers).json()["items"]
    target = next(t for t in targets if t["id"] == "vt-04-uaf")
    created = gateway.post(
        f"{LAB}/experiments",
        json={
            "title": unique("Does ASan catch vt-04"),
            "target_id": target["id"],
            "technique": "sanitizer-run",
            "hypothesis": "Only AddressSanitizer reports the use after free; FORTIFY cannot.",
            "method": "make lab-targets: compare the four builds on the trigger input.",
        },
        headers=owner_headers,
    )
    assert created.status_code == 201, created.text
    experiment = created.json()
    contract("LabExperiment", experiment)
    assert experiment["target_sha256"] == target["vuln_sha256"]
    assert experiment["status"] == "open"

    unknown = gateway.post(
        f"{LAB}/experiments",
        json={
            **{k: experiment[k] for k in ("technique", "hypothesis", "method")},
            "title": "x" * 5,
            "target_id": "vt-99",
        },
        headers=owner_headers,
    )
    assert unknown.status_code == 422, unknown.text

    response = gateway.post(
        f"{LAB}/experiments/{experiment['id']}/findings",
        json={
            "title": "Session freed before its last use",
            "cwe": "CWE-416",
            "severity": "high",
            "description": "close_session frees the record and log_session then reads it.",
        },
        headers=owner_headers,
    )
    assert response.status_code == 201, response.text
    finding = response.json()
    contract("LabFinding", finding)
    path = f"{LAB}/findings/{finding['id']}"

    skipped = gateway.patch(
        path,
        json={"status": "verified", "verification": "a regression test"},
        headers=owner_headers,
    )
    assert skipped.status_code == 422, skipped.text
    vague = gateway.patch(
        path, json={"status": "mitigated", "mitigation": "fixed"}, headers=owner_headers
    )
    assert vague.status_code == 422, vague.text
    mitigated = gateway.patch(
        path,
        json={
            "status": "mitigated",
            "mitigation": "Clear the pointer after free and log before closing.",
        },
        headers=owner_headers,
    )
    assert mitigated.status_code == 200 and mitigated.json()["status"] == "mitigated", (
        mitigated.text
    )
    verified = gateway.patch(
        path,
        json={
            "status": "verified",
            "verification": "vt-04-uaf fixed build: ASan run clean on the trigger",
        },
        headers=owner_headers,
    )
    assert verified.status_code == 200 and verified.json()["status"] == "verified", verified.text
    again = gateway.patch(
        path, json={"status": "mitigated", "mitigation": "x" * 20}, headers=owner_headers
    )
    assert again.status_code == 422, again.text

    concluded = gateway.patch(
        f"{LAB}/experiments/{experiment['id']}",
        json={
            "observations": "No build without ASan reported anything.",
            "result": "Use after free needs a sanitizer to be seen.",
            "status": "concluded",
        },
        headers=owner_headers,
    )
    assert concluded.status_code == 200, concluded.text
    detail = gateway.get(f"{LAB}/experiments/{experiment['id']}", headers=owner_headers)
    assert detail.status_code == 200
    contract("LabExperimentDetail", detail.json())
    assert detail.json()["status"] == "concluded" and detail.json()["finding_count"] == 1
    closed = gateway.patch(
        f"{LAB}/experiments/{experiment['id']}",
        json={"observations": "more"},
        headers=owner_headers,
    )
    assert closed.status_code == 409, closed.text

    audit = gateway.get(
        f"{LAB}/audit", params={"resource_id": finding["id"]}, headers=owner_headers
    )
    assert audit.status_code == 200
    actions = [e["action"] for e in audit.json()["items"]]
    assert actions == ["lab.findings.verified", "lab.findings.mitigated", "lab.findings.create"], (
        actions
    )
    verify = gateway.get(f"{LAB}/audit/verify", headers=owner_headers).json()
    assert verify["valid"] is True, verify


def _sensor_ready(gateway: httpx.Client, headers: dict[str, str]) -> bool:
    sensors = gateway.get("/api/v1/network/sensors", headers=headers).json()["items"]
    return any(s["status"] == "reporting" and not s["engine_error"] for s in sensors)


def test_environment_can_be_destroyed_while_provisioning(
    gateway: httpx.Client,
    owner_headers: dict[str, str],
    make_project: ProjectFactory,
    contract: ContractCheck,
) -> None:
    """Start, then destroy before it is READY: nothing it created may survive."""
    if not _sensor_ready(gateway, owner_headers):
        if REQUIRE_SENSOR:
            pytest.fail("PF_REQUIRE_NETGUARD_SENSOR=1 but no healthy sensor is reporting")
        pytest.skip("no NetGuard sensor on this host")
    project = make_project()
    name = unique("it")
    response = gateway.post(
        f"{LAB}/environments",
        json={"name": name, "project_id": project["id"], "ttl_seconds": 600},
        headers=owner_headers,
    )
    assert response.status_code == 202, response.text
    env = response.json()
    contract("LabEnvironment", env)
    assert env["state"] == "REQUESTED" and env["isolation"]["status"] == "pending"
    taken = gateway.post(
        f"{LAB}/environments",
        json={"name": name, "project_id": project["id"]},
        headers=owner_headers,
    )
    assert taken.status_code == 409, taken.text

    deadline = time.monotonic() + 300
    while env["state"] == "REQUESTED" and time.monotonic() < deadline:
        time.sleep(2)
        env = gateway.get(f"{LAB}/environments/{env['id']}", headers=owner_headers).json()

    unconfirmed = gateway.delete(f"{LAB}/environments/{env['id']}", headers=owner_headers)
    assert unconfirmed.status_code == 428, unconfirmed.text
    destroying = gateway.delete(
        f"{LAB}/environments/{env['id']}", params={"confirm": name}, headers=owner_headers
    )
    assert destroying.status_code == 202, destroying.text

    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        env = gateway.get(f"{LAB}/environments/{env['id']}", headers=owner_headers).json()
        if env["state"] in ("DESTROYED", "FAILED"):
            break
        time.sleep(5)
    assert env["state"] == "DESTROYED", env
    contract("LabEnvironment", env)
    for workload in env["workloads"]:
        response = gateway.get(f"/api/v1/cloud/workloads/{workload['id']}", headers=owner_headers)
        assert response.status_code == 404 or response.json()["state"] == "DELETED", response.text
    if env.get("network_id"):
        response = gateway.get(f"/api/v1/cloud/networks/{env['network_id']}", headers=owner_headers)
        assert response.status_code == 404 or response.json().get("deleted_at"), response.text
    listed = gateway.get(f"{LAB}/environments", headers=owner_headers).json()["items"]
    assert env["id"] not in {e["id"] for e in listed}
    ended = gateway.get(
        f"{LAB}/environments", params={"include": "ended"}, headers=owner_headers
    ).json()["items"]
    assert env["id"] in {e["id"] for e in ended}
