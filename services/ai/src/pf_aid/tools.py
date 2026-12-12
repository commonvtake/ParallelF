"""The read-only tool layer.

Each tool is a parameterised, bounded query against another service's read
API. Arguments are validated before any request; outputs keep only
allowlisted fields, truncate attacker-influenced strings, and become
:class:`Evidence` records. No tool can change anything, and none can reach
secrets: there is no tool for keys, credentials, cloud-init data or
environment variables, and the allowlists below never include them.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from pf_aid.evidence import Evidence, evidence_id, parse_time

MAX_TEXT = 200
MAX_DETAILS = 20
MAX_EVENT_WINDOW = timedelta(hours=24)
MAX_ALERT_WINDOW = timedelta(days=7)


class ToolError(Exception):
    """A tool call that could not be answered; returned to the model as data."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ReadAPI(Protocol):
    """GET-only access to the platform's read endpoints."""

    async def get(self, path: str, params: Mapping[str, str | int] | None = None) -> Any:
        """Return the decoded JSON body, or raise :class:`ToolError`."""
        ...


# --- Sanitising ------------------------------------------------------------------


def text(value: object, limit: int = MAX_TEXT) -> str:
    """A string safe to show the model: control characters removed, bounded length."""
    s = "" if value is None else str(value)
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    return s if len(s) <= limit else s[: limit - 1] + "…"


def details(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    out: dict[str, str] = {}
    for key in sorted(value)[:MAX_DETAILS]:
        out[text(key, 60)] = text(value[key])
    return out


def ip_of(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def port_of(value: object) -> int | None:
    return value if isinstance(value, int) and 0 < value < 65536 else None


def party(value: object) -> dict[str, str] | None:
    """An attribution, without owner subjects: kind, entity, display name, IP."""
    if not isinstance(value, dict):
        return None
    out = {
        k: text(value[k]) for k in ("ip", "kind", "entity_id", "name", "project_id") if value.get(k)
    }
    return out or None


# --- Records ---------------------------------------------------------------------


def _times(*values: object) -> tuple[datetime, ...]:
    return tuple(t for t in (parse_time(v) for v in values) if t is not None)


def alert_record(a: Mapping[str, Any]) -> Evidence:
    attribution = a.get("attribution") or {}
    src, dst = party(attribution.get("source")), party(attribution.get("destination"))
    data: dict[str, Any] = {
        "type": "alert",
        "id": text(a.get("id")),
        "detector": text(a.get("detector")),
        "rule_id": text(a.get("rule_id")),
        "title": text(a.get("title")),
        "severity": text(a.get("severity")),
        "status": text(a.get("status")),
        "count": a.get("count") if isinstance(a.get("count"), int) else 0,
        "src_ip": ip_of(a.get("src_ip")),
        "dst_ip": ip_of(a.get("dst_ip")),
        "first_seen_at": text(a.get("first_seen_at")),
        "last_seen_at": text(a.get("last_seen_at")),
        "details": details(a.get("details")),
        "source": src,
        "destination": dst,
        "incident_id": text(a.get("incident_id")) or None,
    }
    ips = {ip for ip in (data["src_ip"], data["dst_ip"]) if ip}
    entities = set()
    for p in (src, dst):
        if p and p.get("entity_id"):
            entities.add(_entity(p))
    ports = {p for p in (port_of(_int(data["details"].get("dst_port"))),) if p}
    return Evidence(
        id=evidence_id("alert", data["id"]),
        kind="alert",
        data={k: v for k, v in data.items() if v not in (None, {}, "")},
        times=_times(a.get("first_seen_at"), a.get("last_seen_at")),
        ips=frozenset(ips),
        ports=frozenset(ports),
        entities=frozenset(entities),
    )


def _int(value: object) -> int | None:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _entity(p: Mapping[str, str]) -> str:
    kind = {"workload": "workload", "vpn_device": "device", "network_gateway": "network"}.get(
        p.get("kind", ""), "entity"
    )
    return f"{kind}:{p['entity_id']}"


def event_record(e: Mapping[str, Any]) -> Evidence:
    data: dict[str, Any] = {
        "type": "event",
        "id": e.get("id"),
        "ts": text(e.get("ts")),
        "kind": text(e.get("kind")),
        "iface": text(e.get("iface")),
        "src_ip": ip_of(e.get("src_ip")),
        "src_port": port_of(e.get("src_port")),
        "dst_ip": ip_of(e.get("dst_ip")),
        "dst_port": port_of(e.get("dst_port")),
        "proto": text(e.get("proto")),
        "app_proto": text(e.get("app_proto")),
        "community_id": text(e.get("community_id")),
        "details": details(e.get("details")),
        "raw_sha256": text(e.get("raw_sha256"), 64),
    }
    return Evidence(
        id=evidence_id("event", str(e.get("id"))),
        kind="event",
        data={k: v for k, v in data.items() if v not in (None, {}, "")},
        times=_times(e.get("ts")),
        ips=frozenset(ip for ip in (data["src_ip"], data["dst_ip"]) if ip),
        ports=frozenset(p for p in (data["src_port"], data["dst_port"]) if p),
    )


def incident_record(i: Mapping[str, Any]) -> Evidence:
    alerts = [a for a in i.get("alerts") or [] if isinstance(a, dict)]
    timeline = [t for t in i.get("timeline") or [] if isinstance(t, dict)][-20:]
    data: dict[str, Any] = {
        "type": "incident",
        "id": text(i.get("id")),
        "title": text(i.get("title")),
        "severity": text(i.get("severity")),
        "status": text(i.get("status")),
        "summary": text(i.get("summary"), 1000),
        "created_at": text(i.get("created_at")),
        "alert_ids": [text(a.get("id")) for a in alerts],
        "timeline": [
            {"ts": text(t.get("ts")), "kind": text(t.get("kind")), "body": text(t.get("body"), 300)}
            for t in timeline
        ],
        "evidence_items": len(i.get("evidence") or []),
    }
    return Evidence(
        id=evidence_id("incident", data["id"]),
        kind="incident",
        data=data,
        times=_times(i.get("created_at"), *(t.get("ts") for t in timeline)),
        entities=frozenset(f"alert:{a}" for a in data["alert_ids"]),
    )


def asset_record(a: Mapping[str, Any]) -> Evidence:
    ip = ip_of(a.get("ip")) or ""
    attribution = party(a.get("attribution"))
    ports = [p for p in (port_of(x) for x in a.get("open_ports") or []) if p][:64]
    data: dict[str, Any] = {
        "type": "asset",
        "ip": ip,
        "first_seen_at": text(a.get("first_seen_at")),
        "last_seen_at": text(a.get("last_seen_at")),
        "first_iface": text(a.get("first_iface")),
        "events": a.get("events") if isinstance(a.get("events"), int) else 0,
        "open_ports": ports,
        "attribution": attribution,
    }
    return Evidence(
        id=evidence_id("asset", ip),
        kind="asset",
        data={k: v for k, v in data.items() if v not in (None, "")},
        times=_times(a.get("first_seen_at"), a.get("last_seen_at")),
        ips=frozenset({ip} if ip else set()),
        ports=frozenset(ports),
        entities=frozenset(
            {_entity(attribution)} if attribution and attribution.get("entity_id") else set()
        ),
    )


def workload_record(w: Mapping[str, Any]) -> Evidence:
    # Allowlist: never spec (boot scripts), env, keys or cloud-init data.
    data: dict[str, Any] = {
        "type": "workload",
        **{
            k: text(w.get(k))
            for k in (
                "id",
                "project_id",
                "name",
                "kind",
                "template",
                "network",
                "network_id",
                "state",
            )
        },
        "ip": ip_of(w.get("ip")),
        "created_by": text(w.get("created_by")),
        "created_at": text(w.get("created_at")),
        "state_changed_at": text(w.get("state_changed_at")),
        "deleted_at": text(w.get("deleted_at")) or None,
    }
    return Evidence(
        id=evidence_id("workload", data["id"]),
        kind="workload",
        data={k: v for k, v in data.items() if v not in (None, "")},
        times=_times(w.get("created_at"), w.get("state_changed_at"), w.get("deleted_at")),
        ips=frozenset({data["ip"]} if data["ip"] else set()),
        entities=frozenset(
            {f"workload:{data['id']}", f"network:{data['network_id']}"} - {"network:"}
        ),
    )


# --- Arguments -------------------------------------------------------------------

UUID = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IncidentArgs(_Args):
    incident_id: str = Field(pattern=UUID, description="The incident's ID")


class AlertArgs(_Args):
    alert_id: str = Field(pattern=UUID, description="The alert's ID")


class WorkloadArgs(_Args):
    workload_id: str = Field(pattern=UUID, description="The Cloud workload's ID")


class _IPArgs(_Args):
    ip: str = Field(description="An IPv4 or IPv6 address")

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        parsed = ip_of(v)
        if parsed is None:
            raise ValueError("not an IP address")
        return parsed


class AssetArgs(_IPArgs):
    pass


def _window(since: str, until: str | None, limit: timedelta) -> tuple[datetime, datetime]:
    start = parse_time(since)
    end = parse_time(until) if until else datetime.now(UTC)
    if start is None or end is None:
        raise ValueError("since and until must be RFC 3339 timestamps with a time zone")
    if end <= start:
        raise ValueError("until must be after since")
    if end - start > limit:
        raise ValueError(f"the window may span at most {int(limit.total_seconds() // 3600)} hours")
    return start, end


class AlertListArgs(_IPArgs):
    since: str = Field(description="RFC 3339 start of the window (at most 7 days long)")
    until: str | None = Field(default=None, description="RFC 3339 end of the window; default now")
    limit: int = Field(default=20, ge=1, le=50)

    @model_validator(mode="after")
    def _check(self) -> AlertListArgs:
        _window(self.since, self.until, MAX_ALERT_WINDOW)
        return self


class EventQueryArgs(_IPArgs):
    kind: str | None = Field(default=None, pattern=r"^(flow|dns|http|tls|alert|anomaly|discovery)$")
    since: str = Field(description="RFC 3339 start of the window (at most 24 hours long)")
    until: str | None = Field(default=None, description="RFC 3339 end of the window; default now")
    limit: int = Field(default=50, ge=1, le=200)

    @model_validator(mode="after")
    def _check(self) -> EventQueryArgs:
        _window(self.since, self.until, MAX_EVENT_WINDOW)
        return self


# --- Registry --------------------------------------------------------------------


@dataclass
class ToolResult:
    """What a call returned: evidence records, or an error for the model."""

    evidence: list[Evidence] = field(default_factory=list)
    error: ToolError | None = None
    note: str = ""

    def payload(self) -> dict[str, Any]:
        if self.error:
            return {"error": {"code": self.error.code, "message": self.error.message}}
        out: dict[str, Any] = {"records": [e.view() for e in self.evidence]}
        if self.note:
            out["note"] = self.note
        return out


Handler = Callable[[ReadAPI, Any], Any]


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    args: type[_Args]
    run: Handler

    def definition(self) -> dict[str, Any]:
        schema = self.args.model_json_schema()
        schema.pop("title", None)
        return {"name": self.name, "description": self.description, "input_schema": schema}


async def _get_incident(api: ReadAPI, a: IncidentArgs) -> ToolResult:
    body = await api.get(f"/api/v1/network/incidents/{a.incident_id}")
    records = [incident_record(body), *[alert_record(x) for x in body.get("alerts") or []][:20]]
    return ToolResult(records)


async def _get_alert(api: ReadAPI, a: AlertArgs) -> ToolResult:
    body = await api.get(f"/api/v1/network/alerts/{a.alert_id}")
    events = [event_record(e) for e in body.get("events") or []][:50]
    return ToolResult([alert_record(body), *events])


async def _list_alerts(api: ReadAPI, a: AlertListArgs) -> ToolResult:
    start, end = _window(a.since, a.until, MAX_ALERT_WINDOW)
    body = await api.get("/api/v1/network/alerts", {"ip": a.ip, "limit": 200})
    records = []
    for item in body.get("items") or []:
        last, first = parse_time(item.get("last_seen_at")), parse_time(item.get("first_seen_at"))
        if last and first and last >= start and first <= end:
            records.append(alert_record(item))
    return ToolResult(
        records[: a.limit], note=f"{len(records)} alerts involve {a.ip} in the window"
    )


async def _query_events(api: ReadAPI, a: EventQueryArgs) -> ToolResult:
    start, end = _window(a.since, a.until, MAX_EVENT_WINDOW)
    params: dict[str, str | int] = {
        "ip": a.ip,
        "since": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "limit": 500,
    }
    if a.kind:
        params["kind"] = a.kind
    body = await api.get("/api/v1/network/events", params)
    records = []
    for item in body.get("items") or []:
        ts = parse_time(item.get("ts"))
        if ts and start <= ts <= end:
            records.append(event_record(item))
    note = f"{len(records)} events matched" + (
        f"; the first {a.limit} are shown" if len(records) > a.limit else ""
    )
    return ToolResult(records[: a.limit], note=note)


async def _get_asset(api: ReadAPI, a: AssetArgs) -> ToolResult:
    body = await api.get("/api/v1/network/assets")
    for item in body.get("items") or []:
        if ip_of(item.get("ip")) == a.ip:
            return ToolResult([asset_record(item)])
    return ToolResult(error=ToolError("not_found", f"NetGuard has no asset record for {a.ip}"))


async def _get_workload(api: ReadAPI, a: WorkloadArgs) -> ToolResult:
    return ToolResult([workload_record(await api.get(f"/api/v1/cloud/workloads/{a.workload_id}"))])


TOOLS: dict[str, Tool] = {
    t.name: t
    for t in (
        Tool(
            "get_incident",
            "A NetGuard incident: title, severity, status, summary, its alerts and recent "
            "timeline.",
            IncidentArgs,
            _get_incident,
        ),
        Tool(
            "get_alert",
            "One alert with its attribution and the events that triggered it.",
            AlertArgs,
            _get_alert,
        ),
        Tool(
            "list_alerts",
            "Alerts whose source or destination is an IP, within a window of at most 7 days.",
            AlertListArgs,
            _list_alerts,
        ),
        Tool(
            "query_events",
            "Telemetry events (flow, dns, http, tls, alert, anomaly, discovery) involving an IP, "
            "within a window of at most 24 hours.",
            EventQueryArgs,
            _query_events,
        ),
        Tool(
            "get_asset",
            "What NetGuard knows about an address: first and last seen, open ports, attribution.",
            AssetArgs,
            _get_asset,
        ),
        Tool(
            "get_workload",
            "A Cloud workload's metadata (no boot scripts, environment or keys).",
            WorkloadArgs,
            _get_workload,
        ),
    )
}


async def call(api: ReadAPI, name: str, raw: object) -> ToolResult:
    """Validate and run one tool call; every failure becomes a ToolResult error."""
    tool = TOOLS.get(name)
    if tool is None:
        return ToolResult(
            error=ToolError("unknown_tool", f"there is no tool named {text(name, 60)!r}")
        )
    try:
        args = tool.args.model_validate(raw if isinstance(raw, dict) else {})
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(map(str, e['loc'])) or 'input'}: {e['msg']}" for e in exc.errors()
        )
        return ToolResult(error=ToolError("invalid_arguments", text(problems, 500)))
    try:
        result: ToolResult = await tool.run(api, args)
    except ToolError as exc:
        return ToolResult(error=exc)
    return result
