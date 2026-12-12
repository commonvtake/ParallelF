"""ParallelF AI Investigator: contract, permissions, a real investigation and its approval.

These run against whichever engine pf-aid is configured with; CI has no model
provider key, so the offline investigator answers. The tool layer, step log,
citation validator, approval and audit chain are the same for both engines.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from typing import Any

import httpx
import psycopg
import pytest

ContractCheck = Callable[[str, object], None]

AI = "/api/v1/ai"
KEYCLOAK_URL = os.environ.get("PF_KEYCLOAK_URL", "http://localhost:8080")


def unique(prefix: str) -> str:
    return f"{prefix}-{os.urandom(3).hex()}"


def new_incident(gateway: httpx.Client, headers: dict[str, str]) -> dict[str, Any]:
    response = gateway.post(
        "/api/v1/network/incidents",
        json={
            "title": unique("ai-it"),
            "severity": "medium",
            "summary": "For the AI integration tests.",
        },
        headers=headers,
    )
    assert response.status_code == 201, response.text
    body: dict[str, Any] = response.json()
    return body


def finished(gateway: httpx.Client, headers: dict[str, str], iid: str) -> dict[str, Any]:
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        body: dict[str, Any] = gateway.get(f"{AI}/investigations/{iid}", headers=headers).json()
        if body["status"] not in ("queued", "running"):
            return body
        time.sleep(1)
    pytest.fail(f"investigation {iid} did not finish")


def service_headers() -> dict[str, str]:
    response = httpx.post(
        f"{KEYCLOAK_URL}/realms/parallelf/protocol/openid-connect/token",
        data={
            "grant_type": "client_credentials",
            "client_id": "parallelf-aid",
            "client_secret": os.environ["PF_AID_CLIENT_SECRET"],
        },
        timeout=10,
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_ai_info_reports_available_capabilities(
    gateway: httpx.Client, viewer_headers: dict[str, str], contract: ContractCheck
) -> None:
    response = gateway.get(f"{AI}/info", headers=viewer_headers)
    assert response.status_code == 200
    info = response.json()
    contract("AIInfo", info)
    assert info["service"] == "pf-aid"
    assert [c["name"] for c in info["capabilities"]] == [
        "investigations",
        "evidence-tools",
        "citation-validation",
    ]
    assert {c["status"] for c in info["capabilities"]} == {"available"}


def test_request_id_reaches_the_python_service(
    gateway: httpx.Client, viewer_headers: dict[str, str]
) -> None:
    response = gateway.get(
        f"{AI}/no-such-route", headers={**viewer_headers, "X-Request-ID": "integration-test-ai-01"}
    )
    assert response.status_code == 404
    assert response.headers["x-request-id"] == "integration-test-ai-01"
    assert response.json()["request_id"] == "integration-test-ai-01"


def test_permissions(
    gateway: httpx.Client, owner_headers: dict[str, str], viewer_headers: dict[str, str]
) -> None:
    for path in ("/investigations", "/audit", "/audit/verify"):
        assert gateway.get(AI + path).status_code == 401, path
    assert gateway.get(f"{AI}/investigations", headers=viewer_headers).status_code == 200
    incident = new_incident(gateway, owner_headers)
    refused = gateway.post(
        f"{AI}/investigations", json={"incident_id": incident["id"]}, headers=viewer_headers
    )
    assert refused.status_code == 403, refused.text
    assert gateway.get(f"{AI}/audit", headers=viewer_headers).status_code == 403


def test_input_is_validated(gateway: httpx.Client, owner_headers: dict[str, str]) -> None:
    assert (
        gateway.post(
            f"{AI}/investigations", json={"incident_id": "x"}, headers=owner_headers
        ).status_code
        == 422
    )
    unknown = gateway.post(
        f"{AI}/investigations",
        json={"incident_id": "99999999-9999-4999-8999-999999999999"},
        headers=owner_headers,
    )
    assert unknown.status_code == 422, unknown.text
    assert unknown.json()["errors"][0]["field"] == "incident_id"
    assert gateway.get(f"{AI}/investigations/not-a-uuid", headers=owner_headers).status_code == 404


def test_investigation_is_validated_and_approved_onto_the_incident(
    gateway: httpx.Client, owner_headers: dict[str, str], contract: ContractCheck
) -> None:
    incident = new_incident(gateway, owner_headers)
    response = gateway.post(
        f"{AI}/investigations", json={"incident_id": incident["id"]}, headers=owner_headers
    )
    assert response.status_code == 202, response.text
    contract("AIInvestigation", response.json())
    inv = finished(gateway, owner_headers, response.json()["id"])
    contract("AIInvestigationDetail", inv)
    assert inv["status"] == "validated", inv
    assert inv["validation"] == {
        "valid": True,
        "status": "validated",
        "claims": len(inv["report"]["claims"]),
        "cited": inv["validation"]["cited"],
        "problems": [],
        "unverified_claims": [],
    }
    assert inv["report"]["claims"][0]["evidence"] == [f"incident:{incident['id']}"]
    assert inv["steps"][0]["name"] == "get_incident" and len(inv["steps"][0]["output_sha256"]) == 64
    listed = gateway.get(
        f"{AI}/investigations", params={"incident_id": incident["id"]}, headers=owner_headers
    )
    assert [i["id"] for i in listed.json()["items"]] == [inv["id"]]

    approved = gateway.post(
        f"{AI}/investigations/{inv['id']}/approve",
        json={"note": "Integration test."},
        headers=owner_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["approval"]["note"] == "Integration test."
    timeline = gateway.get(
        f"/api/v1/network/incidents/{incident['id']}", headers=owner_headers
    ).json()["timeline"]
    assert any(f"AI investigation {inv['id']} approved by owner" in t["body"] for t in timeline)
    again = gateway.post(f"{AI}/investigations/{inv['id']}/approve", json={}, headers=owner_headers)
    assert again.status_code == 409

    audit = gateway.get(
        f"{AI}/audit", params={"resource_id": inv["id"]}, headers=owner_headers
    ).json()["items"]
    assert [e["action"] for e in audit] == [
        "ai.reports.approve",
        "ai.investigations.finish",
        "ai.investigations.create",
    ]
    assert gateway.get(f"{AI}/audit/verify", headers=owner_headers).json()["valid"] is True


def test_service_account_can_only_read(
    gateway: httpx.Client, owner_headers: dict[str, str]
) -> None:
    incident = new_incident(gateway, owner_headers)
    headers = service_headers()
    path = f"/api/v1/network/incidents/{incident['id']}"
    assert gateway.get(path, headers=headers).status_code == 200
    assert gateway.patch(path, json={"note": "x"}, headers=headers).status_code == 403
    assert gateway.post("/api/v1/cloud/networks", json={}, headers=headers).status_code == 403
    assert (
        gateway.post(
            f"{AI}/investigations", json={"incident_id": incident["id"]}, headers=headers
        ).status_code
        == 403
    )


def test_runtime_role_cannot_rewrite_history_or_read_other_schemas() -> None:
    port = os.environ.get("PF_POSTGRES_HOST_PORT", "5432")
    url = f"postgresql://pf_ai:{os.environ['PF_AI_DB_PASSWORD']}@localhost:{port}/parallelf"
    with psycopg.connect(url, autocommit=True, connect_timeout=10) as conn:
        for statement in (
            "UPDATE ai.audit_log SET action = 'x'",
            "DELETE FROM ai.audit_log",
            "DELETE FROM ai.steps",
            "SELECT count(*) FROM netguard.alerts",
            "SELECT count(*) FROM core.projects",
        ):
            with pytest.raises(psycopg.Error):
                conn.execute(statement)
