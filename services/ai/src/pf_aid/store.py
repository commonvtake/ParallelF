"""pf-aid's own schema: investigations, their step log and the audit chain."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from pf_aid.orchestrator import Outcome
from pf_aid.session import Session, Step

ZERO_HASH = bytes(32)
INVESTIGATION_COLUMNS = """id::text, incident_id::text, engine, model, status, error, report, validation, tool_calls,
    input_tokens, output_tokens, bytes_sent, requested_by, requested_by_name, created_at, started_at, finished_at,
    approved_by, approved_by_name, approved_at, approval_note"""


class NotFound(Exception):
    pass


class InvalidState(Exception):
    pass


@dataclass(frozen=True)
class Actor:
    type: str  # user, system
    id: str
    name: str = ""
    request_id: str = ""


SYSTEM = Actor(type="system", id="pf-aid", name="pf-aid")


def _ts(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z") if value else None


def investigation_view(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": row["id"],
        "incident_id": row["incident_id"],
        "engine": row["engine"],
        "model": row["model"],
        "status": row["status"],
        "error": row["error"],
        "usage": {k: row[k] for k in ("tool_calls", "input_tokens", "output_tokens", "bytes_sent")},
        "requested_by": row["requested_by"],
        "requested_by_name": row["requested_by_name"],
        "created_at": _ts(row["created_at"]),
    }
    for key in ("started_at", "finished_at"):
        if row[key]:
            out[key] = _ts(row[key])
    if row["report"] is not None:
        out["report"] = row["report"]
    if row["validation"] is not None:
        out["validation"] = row["validation"]
    if row["approved_at"]:
        out["approval"] = {
            "by": row["approved_by"],
            "by_name": row["approved_by_name"] or "",
            "at": _ts(row["approved_at"]),
            "note": row["approval_note"] or "",
        }
    return out


def step_view(row: dict[str, Any]) -> dict[str, Any]:
    out = {
        k: row[k]
        for k in (
            "seq",
            "kind",
            "name",
            "arguments",
            "output_sha256",
            "evidence_ids",
            "error",
            "duration_ms",
            "input_tokens",
            "output_tokens",
            "bytes_sent",
        )
    }
    out["evidence_ids"] = list(out["evidence_ids"])
    return out


def validation_json(outcome: Outcome) -> dict[str, Any] | None:
    v = outcome.validation
    if v is None:
        return None
    return {
        "valid": v.valid,
        "status": v.status,
        "claims": v.claims,
        "cited": v.cited,
        "problems": [asdict(p) for p in v.problems],
        "unverified_claims": v.unverified_claims(),
    }


def _hash(prev: bytes, entry: dict[str, Any]) -> bytes:
    canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(prev + canonical).digest()


class Store:
    def __init__(self, url: str) -> None:
        self._url = url

    @asynccontextmanager
    async def _conn(self) -> AsyncIterator[psycopg.AsyncConnection[dict[str, Any]]]:
        conn = await psycopg.AsyncConnection.connect(
            self._url, row_factory=dict_row, connect_timeout=5
        )
        try:
            async with conn.transaction():
                yield conn
        finally:
            await conn.close()

    async def ping(self) -> None:
        async with self._conn() as c:
            await c.execute("SELECT 1")

    # --- audit -------------------------------------------------------------------

    async def _audit(
        self,
        c: psycopg.AsyncConnection[dict[str, Any]],
        actor: Actor,
        action: str,
        rtype: str,
        rid: str,
        details: dict[str, Any],
        outcome: str = "success",
    ) -> None:
        await c.execute("SELECT pg_advisory_xact_lock(hashtext('ai.audit_log'))")
        cur = await c.execute("SELECT hash FROM ai.audit_log ORDER BY seq DESC LIMIT 1")
        last = await cur.fetchone()
        prev = bytes(last["hash"]) if last else ZERO_HASH
        entry = {
            "id": str(uuid.uuid4()),
            "ts": _ts(datetime.now(UTC)),
            "actor_type": actor.type,
            "actor_id": actor.id,
            "actor_name": actor.name,
            "action": action,
            "resource_type": rtype,
            "resource_id": rid,
            "outcome": outcome,
            "request_id": actor.request_id,
            "details": details,
        }
        await c.execute(
            """INSERT INTO ai.audit_log (id, ts, actor_type, actor_id, actor_name, action, resource_type, resource_id,
                   outcome, request_id, details, prev_hash, hash)
               VALUES (%(id)s, %(ts)s, %(actor_type)s, %(actor_id)s, %(actor_name)s, %(action)s, %(resource_type)s,
                   %(resource_id)s, %(outcome)s, %(request_id)s, %(details_json)s, %(prev)s, %(hash)s)""",
            {**entry, "details_json": Jsonb(details), "prev": prev, "hash": _hash(prev, entry)},
        )

    async def audit_page(
        self, *, limit: int, before: int | None, resource_type: str = "", resource_id: str = ""
    ) -> dict[str, Any]:
        where: list[str] = ["TRUE"]
        args: dict[str, int | str] = {"limit": limit + 1}
        if before:
            where.append("seq < %(before)s")
            args["before"] = before
        if resource_type:
            where.append("resource_type = %(rt)s")
            args["rt"] = resource_type
        if resource_id:
            where.append("resource_id = %(rid)s")
            args["rid"] = resource_id
        async with self._conn() as c:
            cur = await c.execute(
                f"SELECT * FROM ai.audit_log WHERE {' AND '.join(where)} "  # noqa: S608
                "ORDER BY seq DESC LIMIT %(limit)s",
                args,
            )
            rows = await cur.fetchall()
        items = [self._audit_view(r) for r in rows[:limit]]
        page: dict[str, Any] = {"items": items}
        if len(rows) > limit:
            page["next_before"] = items[-1]["seq"]
        return page

    @staticmethod
    def _audit_view(r: dict[str, Any]) -> dict[str, Any]:
        return {
            "seq": r["seq"],
            "id": str(r["id"]),
            "at": _ts(r["ts"]),
            "actor_type": r["actor_type"],
            "actor_id": r["actor_id"],
            "actor_name": r["actor_name"],
            "action": r["action"],
            "resource_type": r["resource_type"],
            "resource_id": r["resource_id"],
            "outcome": r["outcome"],
            "request_id": r["request_id"],
            "details": r["details"],
            "prev_hash": bytes(r["prev_hash"]).hex(),
            "hash": bytes(r["hash"]).hex(),
        }

    async def verify_audit(self) -> dict[str, Any]:
        async with self._conn() as c:
            cur = await c.execute("SELECT * FROM ai.audit_log ORDER BY seq")
            rows = await cur.fetchall()
        prev = ZERO_HASH
        result: dict[str, Any] = {
            "valid": True,
            "entries": len(rows),
            "checked_at": _ts(datetime.now(UTC)),
        }
        for r in rows:
            entry = {
                "id": str(r["id"]),
                "ts": _ts(r["ts"]),
                "actor_type": r["actor_type"],
                "actor_id": r["actor_id"],
                "actor_name": r["actor_name"],
                "action": r["action"],
                "resource_type": r["resource_type"],
                "resource_id": r["resource_id"],
                "outcome": r["outcome"],
                "request_id": r["request_id"],
                "details": r["details"],
            }
            if bytes(r["prev_hash"]) != prev or bytes(r["hash"]) != _hash(prev, entry):
                result.update(valid=False, first_invalid_seq=r["seq"])
                break
            prev = bytes(r["hash"])
        return result

    # --- investigations -------------------------------------------------------------

    async def create(
        self, incident_id: str, engine: str, model: str, actor: Actor
    ) -> dict[str, Any]:
        iid = str(uuid.uuid4())
        async with self._conn() as c:
            cur = await c.execute(
                f"""INSERT INTO ai.investigations (id, incident_id, engine, model, status, requested_by,
                       requested_by_name, created_at)
                    VALUES (%s, %s, %s, %s, 'queued', %s, %s, now()) RETURNING {INVESTIGATION_COLUMNS}""",  # noqa: S608
                (iid, incident_id, engine, model, actor.id, actor.name),
            )
            row = await cur.fetchone()
            await self._audit(
                c,
                actor,
                "ai.investigations.create",
                "investigation",
                iid,
                {"incident_id": incident_id, "engine": engine, "model": model},
            )
        assert row is not None  # noqa: S101
        return investigation_view(row)

    async def start(self, iid: str) -> None:
        async with self._conn() as c:
            await c.execute(
                "UPDATE ai.investigations SET status = 'running', started_at = now() WHERE id = %s",
                (iid,),
            )

    async def add_step(self, iid: str, step: Step) -> None:
        async with self._conn() as c:
            await c.execute(
                """INSERT INTO ai.steps (investigation_id, seq, kind, name, arguments, output_sha256, evidence_ids,
                       error, duration_ms, input_tokens, output_tokens, bytes_sent)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    iid,
                    step.seq,
                    step.kind,
                    step.name[:100],
                    Jsonb(step.arguments),
                    step.output_sha256,
                    step.evidence_ids[:500],
                    step.error[:1000],
                    step.duration_ms,
                    step.input_tokens,
                    step.output_tokens,
                    step.bytes_sent,
                ),
            )

    async def finish(self, iid: str, outcome: Outcome, session: Session) -> None:
        report = outcome.report.model_dump() if outcome.report else None
        async with self._conn() as c:
            await c.execute(
                """UPDATE ai.investigations SET status = %s, error = %s, report = %s, validation = %s, tool_calls = %s,
                       input_tokens = %s, output_tokens = %s, bytes_sent = %s, finished_at = now() WHERE id = %s""",
                (
                    outcome.status,
                    outcome.error[:1000],
                    Jsonb(report) if report else None,
                    Jsonb(validation_json(outcome)) if outcome.validation else None,
                    session.tool_calls,
                    session.input_tokens,
                    session.output_tokens,
                    sum(s.bytes_sent for s in session.steps),
                    iid,
                ),
            )
            await self._audit(
                c,
                SYSTEM,
                "ai.investigations.finish",
                "investigation",
                iid,
                {
                    "status": outcome.status,
                    "tool_calls": str(session.tool_calls),
                    "claims": str(len(outcome.report.claims)) if outcome.report else "0",
                },
                "success" if outcome.status in ("validated", "needs_review") else "failed",
            )

    async def fail_interrupted(self) -> int:
        async with self._conn() as c:
            cur = await c.execute(
                """UPDATE ai.investigations SET status = 'failed', error = 'interrupted: pf-aid restarted',
                       finished_at = now() WHERE status IN ('queued', 'running') RETURNING id::text"""
            )
            rows = await cur.fetchall()
            for r in rows:
                await self._audit(
                    c,
                    SYSTEM,
                    "ai.investigations.finish",
                    "investigation",
                    r["id"],
                    {"status": "failed", "reason": "restart"},
                    "failed",
                )
        return len(rows)

    async def get(self, iid: str) -> dict[str, Any]:
        async with self._conn() as c:
            cur = await c.execute(
                f"SELECT {INVESTIGATION_COLUMNS} FROM ai.investigations WHERE id = %s",  # noqa: S608
                (iid,),
            )
            row = await cur.fetchone()
            if row is None:
                raise NotFound(iid)
            cur = await c.execute(
                "SELECT * FROM ai.steps WHERE investigation_id = %s ORDER BY seq", (iid,)
            )
            steps = await cur.fetchall()
        return {**investigation_view(row), "steps": [step_view(s) for s in steps]}

    async def list(self, incident_id: str | None, limit: int) -> list[dict[str, Any]]:
        async with self._conn() as c:
            if incident_id:
                cur = await c.execute(
                    f"SELECT {INVESTIGATION_COLUMNS} FROM ai.investigations WHERE incident_id = %s "  # noqa: S608
                    "ORDER BY created_at DESC LIMIT %s",
                    (incident_id, limit),
                )
            else:
                cur = await c.execute(
                    f"SELECT {INVESTIGATION_COLUMNS} FROM ai.investigations "  # noqa: S608
                    "ORDER BY created_at DESC LIMIT %s",
                    (limit,),
                )
            rows = await cur.fetchall()
        return [investigation_view(r) for r in rows]

    async def tokens_today(self) -> int:
        async with self._conn() as c:
            cur = await c.execute(
                """SELECT COALESCE(SUM(input_tokens + output_tokens), 0) AS n FROM ai.steps
                   WHERE kind = 'model' AND created_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'"""
            )
            row = await cur.fetchone()
        return int(row["n"]) if row else 0

    async def approve(self, iid: str, actor: Actor, note: str) -> dict[str, Any]:
        async with self._conn() as c:
            cur = await c.execute(
                f"SELECT {INVESTIGATION_COLUMNS} FROM ai.investigations WHERE id = %s FOR UPDATE",  # noqa: S608
                (iid,),
            )
            row = await cur.fetchone()
            if row is None:
                raise NotFound(iid)
            if row["status"] != "validated" or row["approved_at"] is not None:
                raise InvalidState(row["status"])
            cur = await c.execute(
                f"""UPDATE ai.investigations SET approved_by = %s, approved_by_name = %s, approved_at = now(),
                       approval_note = %s WHERE id = %s RETURNING {INVESTIGATION_COLUMNS}""",  # noqa: S608
                (actor.id, actor.name, note, iid),
            )
            row = await cur.fetchone()
            await self._audit(
                c,
                actor,
                "ai.reports.approve",
                "investigation",
                iid,
                {"incident_id": row["incident_id"] if row else ""},
            )
        assert row is not None  # noqa: S101
        return investigation_view(row)
