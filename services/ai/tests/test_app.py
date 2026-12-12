import asyncio
import time
from pathlib import Path
from typing import Any

from aid_world import INCIDENT, FakeAPI
from fastapi.testclient import TestClient

from pf_aid.app import Runtime, build_app
from pf_aid.config import Settings
from pf_aid.engines.offline import OfflineEngine
from pf_aid.permissions import RoleModel
from pf_aid.session import Budget, Session, Step
from pf_aid.store import (
    Actor,
    InvalidState,
    NotFound,
    investigation_view,
    step_view,
    validation_json,
)
from pf_common.auth import InvalidTokenError, Principal
from pf_common.settings import load_settings

PERMISSIONS = Path(__file__).resolve().parents[3] / "pkg" / "authz" / "permissions.json"
ENV = {
    "PF_OIDC_ISSUER": "http://localhost:8080/realms/parallelf",
    "PF_OIDC_JWKS_URL": "http://keycloak:8080/realms/parallelf/protocol/openid-connect/certs",
    "PF_VERSION": "1.2.3",
    "PF_DATABASE_URL": "postgres://pf_ai:x@localhost/parallelf",
    "PF_TOKEN_URL": "http://keycloak:8080/realms/parallelf/protocol/openid-connect/token",
    "PF_CLIENT_SECRET": "0123456789abcdef0123",
    "PF_NETGUARD_URL": "http://netguard:9004",
    "PF_CLOUD_URL": "http://cloud:9002",
}
USERS = {
    "analyst": Principal(subject="u-analyst", username="alice", roles=("analyst",)),
    "viewer": Principal(subject="u-viewer", username="victor", roles=("viewer",)),
}


class FakeVerifier:
    def verify(self, token: str) -> Principal:
        if token not in USERS:
            raise InvalidTokenError("rejected")
        return USERS[token]


class MemoryStore:
    def __init__(self) -> None:
        self.rows: dict[str, dict[str, Any]] = {}
        self.steps: dict[str, list[Step]] = {}
        self.audit: list[str] = []
        self.tokens = 0

    def _row(self, iid: str) -> dict[str, Any]:
        if iid not in self.rows:
            raise NotFound(iid)
        return self.rows[iid]

    async def create(
        self, incident_id: str, engine: str, model: str, actor: Actor
    ) -> dict[str, Any]:
        iid = f"00000000-0000-4000-8000-{len(self.rows):012d}"
        self.rows[iid] = {
            "id": iid,
            "incident_id": incident_id,
            "engine": engine,
            "model": model,
            "status": "queued",
            "error": "",
            "report": None,
            "validation": None,
            "tool_calls": 0,
            "input_tokens": 0,
            "output_tokens": 0,
            "bytes_sent": 0,
            "requested_by": actor.id,
            "requested_by_name": actor.name,
            "created_at": None,
            "started_at": None,
            "finished_at": None,
            "approved_by": None,
            "approved_by_name": None,
            "approved_at": None,
            "approval_note": None,
        }
        self.steps[iid] = []
        self.audit.append("ai.investigations.create")
        return investigation_view(self.rows[iid])

    async def start(self, iid: str) -> None:
        self._row(iid)["status"] = "running"

    async def add_step(self, iid: str, step: Step) -> None:
        self.steps[iid].append(step)

    async def finish(self, iid: str, outcome: Any, session: Session) -> None:
        self._row(iid).update(
            status=outcome.status,
            error=outcome.error,
            report=outcome.report.model_dump() if outcome.report else None,
            validation=validation_json(outcome),
            tool_calls=session.tool_calls,
        )
        self.audit.append("ai.investigations.finish")

    async def get(self, iid: str) -> dict[str, Any]:
        steps = [step_view(s.__dict__) for s in self.steps[iid]] if iid in self.steps else []
        return {**investigation_view(self._row(iid)), "steps": steps}

    async def list(self, incident_id: str | None, limit: int) -> list[dict[str, Any]]:
        return [
            investigation_view(r)
            for r in self.rows.values()
            if incident_id in (None, r["incident_id"])
        ][:limit]

    async def tokens_today(self) -> int:
        return self.tokens

    async def approve(self, iid: str, actor: Actor, note: str) -> dict[str, Any]:
        row = self._row(iid)
        if row["status"] != "validated" or row["approved_by"]:
            raise InvalidState(row["status"])
        from datetime import UTC, datetime

        row.update(
            approved_by=actor.id,
            approved_by_name=actor.name,
            approved_at=datetime.now(UTC),
            approval_note=note,
        )
        self.audit.append("ai.reports.approve")
        return investigation_view(row)

    async def audit_page(self, **_: Any) -> dict[str, Any]:
        return {"items": []}

    async def verify_audit(self) -> dict[str, Any]:
        return {"valid": True, "entries": len(self.audit), "checked_at": "2026-12-01T00:00:00Z"}


class FakeNotes:
    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.calls: list[tuple[str, str, str]] = []

    async def add(self, user_token: str, incident_id: str, note: str) -> tuple[int, str]:
        self.calls.append((user_token, incident_id, note))
        return self.status, "" if self.status == 200 else "Requires network.alerts.triage."


def setup(notes: FakeNotes | None = None) -> tuple[TestClient, MemoryStore, FakeNotes]:
    store, notes = MemoryStore(), notes or FakeNotes()
    rt = Runtime(
        store=store,
        read_api=FakeAPI(),
        notes=notes,
        engine=OfflineEngine(),
        model="",
        budget=Budget(),
        roles=RoleModel.load(PERMISSIONS),
    )
    app = build_app(load_settings(Settings, ENV), FakeVerifier(), rt=rt, checks={})
    return TestClient(app), store, notes


def auth(user: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {user}"}


def wait(client: TestClient, iid: str) -> dict[str, Any]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        body: dict[str, Any] = client.get(
            f"/api/v1/ai/investigations/{iid}", headers=auth("analyst")
        ).json()
        if body["status"] not in ("queued", "running"):
            return body
        time.sleep(0.02)
    raise AssertionError("investigation did not finish")


def test_settings_defaults() -> None:
    settings = load_settings(Settings, ENV)
    assert settings.http_port == 9006 and settings.max_tool_calls == 15
    assert settings.anthropic_api_key is None and settings.ai_model == "claude-sonnet-5-5"


def test_health_endpoints_identify_the_service() -> None:
    client, _, _ = setup()
    for path in ("/healthz", "/readyz"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.json() == {"status": "ok", "service": "pf-aid", "version": "1.2.3"}


def test_info_requires_a_token_and_reports_the_engine() -> None:
    client, _, _ = setup()
    assert client.get("/api/v1/ai/info").status_code == 401
    body = client.get("/api/v1/ai/info", headers=auth("viewer")).json()
    assert [c["name"] for c in body["capabilities"]] == [
        "investigations",
        "evidence-tools",
        "citation-validation",
    ]
    assert {c["status"] for c in body["capabilities"]} == {"available"}
    assert "offline investigator" in body["capabilities"][0]["description"]


def test_an_analyst_investigates_and_approves_a_validated_report() -> None:
    with setup()[0] as client:
        store: MemoryStore = client.app.state.runtime.store  # type: ignore[attr-defined]
        notes: FakeNotes = client.app.state.runtime.notes  # type: ignore[attr-defined]
        response = client.post(
            "/api/v1/ai/investigations", json={"incident_id": INCIDENT}, headers=auth("analyst")
        )
        assert response.status_code == 202, response.text
        inv = response.json()
        assert (
            inv["status"] == "queued"
            and inv["engine"] == "offline"
            and inv["requested_by_name"] == "alice"
        )
        done = wait(client, inv["id"])
        assert done["status"] == "validated", done
        assert done["validation"]["valid"] is True and done["validation"]["problems"] == []
        assert done["steps"][0]["name"] == "get_incident"
        listed = client.get(
            f"/api/v1/ai/investigations?incident_id={INCIDENT}", headers=auth("viewer")
        ).json()
        assert [i["id"] for i in listed["items"]] == [inv["id"]]

        assert (
            client.post(
                f"/api/v1/ai/investigations/{inv['id']}/approve", json={}, headers=auth("viewer")
            ).status_code
            == 403
        )
        approved = client.post(
            f"/api/v1/ai/investigations/{inv['id']}/approve",
            json={"note": "Confirmed."},
            headers=auth("analyst"),
        )
        assert approved.status_code == 200, approved.text
        assert approved.json()["approval"]["by_name"] == "alice"
        token, incident, note = notes.calls[0]
        assert token == "analyst" and incident == INCIDENT
        assert "every one cited and validated" in note and note.endswith("Analyst note: Confirmed.")
        again = client.post(
            f"/api/v1/ai/investigations/{inv['id']}/approve", json={}, headers=auth("analyst")
        )
        assert again.status_code == 409
        assert store.audit == [
            "ai.investigations.create",
            "ai.investigations.finish",
            "ai.reports.approve",
        ]


def test_permissions_and_input_are_checked() -> None:
    client, _, _ = setup()
    body = {"incident_id": INCIDENT}
    assert client.post("/api/v1/ai/investigations", json=body).status_code == 401
    assert (
        client.post("/api/v1/ai/investigations", json=body, headers=auth("viewer")).status_code
        == 403
    )
    bad = client.post(
        "/api/v1/ai/investigations", json={"incident_id": "x"}, headers=auth("analyst")
    )
    assert bad.status_code == 422
    unknown = client.post(
        "/api/v1/ai/investigations",
        json={"incident_id": "99999999-9999-4999-8999-999999999999"},
        headers=auth("analyst"),
    )
    assert unknown.status_code == 422 and unknown.json()["errors"][0]["field"] == "incident_id"
    assert client.get("/api/v1/ai/investigations/nope", headers=auth("viewer")).status_code == 404
    assert client.get("/api/v1/ai/audit", headers=auth("viewer")).status_code == 403
    assert client.get("/api/v1/ai/audit/verify", headers=auth("analyst")).json()["valid"] is True


def test_a_refused_note_leaves_the_report_unapproved() -> None:
    with setup(FakeNotes(status=403))[0] as client:
        inv = client.post(
            "/api/v1/ai/investigations", json={"incident_id": INCIDENT}, headers=auth("analyst")
        ).json()
        wait(client, inv["id"])
        response = client.post(
            f"/api/v1/ai/investigations/{inv['id']}/approve", json={}, headers=auth("analyst")
        )
        assert response.status_code == 403 and "network.alerts.triage" in response.json()["detail"]
        assert (
            "approval"
            not in client.get(
                f"/api/v1/ai/investigations/{inv['id']}", headers=auth("analyst")
            ).json()
        )


def test_unfinished_reports_cannot_be_approved() -> None:
    client, store, _ = setup()
    inv = asyncio.run(store.create(INCIDENT, "offline", "", Actor(type="user", id="u", name="u")))
    store.rows[inv["id"]]["status"] = "needs_review"
    response = client.post(
        f"/api/v1/ai/investigations/{inv['id']}/approve", json={}, headers=auth("analyst")
    )
    assert response.status_code == 409
