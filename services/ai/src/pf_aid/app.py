"""HTTP application of pf-aid."""

from __future__ import annotations

import asyncio
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal, Protocol

import httpx
from fastapi import APIRouter, Depends, FastAPI, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from pf_aid import SERVICE_NAME
from pf_aid.clients import ClientCredentials, HttpxPost, IncidentNotes, ServiceReadAPI
from pf_aid.config import Settings
from pf_aid.engines import Engine
from pf_aid.engines.claude import ClaudeConfig, ClaudeEngine
from pf_aid.engines.offline import OfflineEngine
from pf_aid.orchestrator import run
from pf_aid.permissions import (
    AUDIT_READ,
    INVESTIGATIONS_READ,
    INVESTIGATIONS_RUN,
    REPORTS_APPROVE,
    RoleModel,
)
from pf_aid.session import Budget, Session, Step
from pf_aid.store import Actor, InvalidState, NotFound, Store
from pf_aid.tools import ReadAPI
from pf_common.auth import OIDCTokenVerifier, Principal, TokenVerifier, bearer_token
from pf_common.metrics import REGISTRY
from pf_common.problems import FieldError, ProblemError, not_found
from pf_common.web import create_app, require_principal

logger = logging.getLogger(SERVICE_NAME)

INVESTIGATIONS = REGISTRY.counter(
    "pf_ai_investigations_total",
    "Finished investigations, by engine and outcome.",
    "engine",
    "status",
)
MODEL_TOKENS = REGISTRY.counter(
    "pf_ai_model_tokens_total", "Model tokens used by investigations, by direction.", "direction"
)
TOOL_CALLS = REGISTRY.counter(
    "pf_ai_tool_calls_total", "Read-only tool calls made by investigations, by tool.", "tool"
)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class Capability(BaseModel):
    name: str
    status: Literal["available", "not_implemented"]
    description: str


class AIInfo(BaseModel):
    service: str
    version: str
    capabilities: list[Capability]


class InvestigationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    incident_id: str = Field(pattern=UUID.pattern)


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=2000)


class InvestigationStore(Protocol):
    """What the API needs from storage (the PostgreSQL store, or a fake in tests)."""

    async def create(
        self, incident_id: str, engine: str, model: str, actor: Actor
    ) -> dict[str, Any]: ...
    async def start(self, iid: str) -> None: ...
    async def add_step(self, iid: str, step: Step) -> None: ...
    async def finish(self, iid: str, outcome: Any, session: Session) -> None: ...
    async def get(self, iid: str) -> dict[str, Any]: ...
    async def list(self, incident_id: str | None, limit: int) -> list[dict[str, Any]]: ...
    async def tokens_today(self) -> int: ...
    async def approve(self, iid: str, actor: Actor, note: str) -> dict[str, Any]: ...
    async def audit_page(
        self, *, limit: int, before: int | None, resource_type: str = "", resource_id: str = ""
    ) -> dict[str, Any]: ...
    async def verify_audit(self) -> dict[str, Any]: ...


class Notes(Protocol):
    async def add(self, user_token: str, incident_id: str, note: str) -> tuple[int, str]: ...


@dataclass
class Runtime:
    """Everything the routes use, built once per process (injectable for tests)."""

    store: InvestigationStore
    read_api: ReadAPI
    notes: Notes
    engine: Engine
    model: str
    budget: Budget
    roles: RoleModel
    daily_token_budget: int = 0
    tasks: set[asyncio.Task[None]] = field(default_factory=set)

    async def execute(self, iid: str, incident_id: str) -> None:
        await self.store.start(iid)

        async def record(step: Step) -> None:
            await self.store.add_step(iid, step)

        session = Session(self.read_api, incident_id, budget=self.budget, record=record)
        outcome = await run(self.engine, session)
        await self.store.finish(iid, outcome, session)
        INVESTIGATIONS.inc(self.engine.name, outcome.status)
        MODEL_TOKENS.inc("input", amount=session.input_tokens)
        MODEL_TOKENS.inc("output", amount=session.output_tokens)
        for step in session.steps:
            if step.kind == "tool":
                TOOL_CALLS.inc(step.name)
        logger.info(
            "investigation finished",
            extra={
                "investigation": iid,
                "status": outcome.status,
                "tool_calls": session.tool_calls,
            },
        )

    def launch(self, iid: str, incident_id: str) -> None:
        task = asyncio.create_task(self._guarded(iid, incident_id))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def _guarded(self, iid: str, incident_id: str) -> None:
        try:
            await self.execute(iid, incident_id)
        except Exception:
            logger.exception("investigation could not be recorded", extra={"investigation": iid})


def runtime(request: Request) -> Runtime:
    rt: Runtime = request.app.state.runtime
    return rt


def require(permission: str) -> Callable[..., Principal]:
    def dependency(
        request: Request, principal: Annotated[Principal, Depends(require_principal)]
    ) -> Principal:
        if not runtime(request).roles.allowed(principal.roles, permission):
            raise ProblemError(
                403, "forbidden", "Permission denied", f"This requires {permission}."
            )
        return principal

    return dependency


def actor(request: Request, principal: Principal) -> Actor:
    rid = getattr(request.state, "request_id", "") or ""
    return Actor(type="user", id=principal.subject, name=principal.username, request_id=str(rid))


def check_id(value: str, what: str) -> str:
    if not UUID.match(value):
        raise not_found(f"No {what} has this id.")
    return value


router = APIRouter(prefix="/api/v1/ai", tags=["ai"])


@router.get("/info", response_model=AIInfo)
def get_info(request: Request, _p: Annotated[Principal, Depends(require_principal)]) -> AIInfo:
    """Describe the service, which capabilities exist and which engine investigates."""
    rt = runtime(request)
    engine = (
        f"Claude ({rt.model})"
        if rt.engine.name == "claude"
        else "the offline investigator (no model provider)"
    )
    return AIInfo(
        service=SERVICE_NAME,
        version=request.app.version,
        capabilities=[
            Capability(
                name="investigations",
                status="available",
                description=f"Read-only, evidence-cited investigation of an incident, by {engine}.",
            ),
            Capability(
                name="evidence-tools",
                status="available",
                description="Bounded, parameterised queries over NetGuard telemetry and Cloud "
                "workloads.",
            ),
            Capability(
                name="citation-validation",
                status="available",
                description="Deterministic check that every claim cites evidence retrieved in "
                "the investigation.",
            ),
        ],
    )


@router.post("/investigations", status_code=202)
async def create_investigation(
    request: Request,
    body: InvestigationCreate,
    principal: Annotated[Principal, Depends(require(INVESTIGATIONS_RUN))],
) -> Any:
    rt = runtime(request)
    if (
        rt.engine.name == "claude"
        and rt.daily_token_budget
        and await rt.store.tokens_today() >= rt.daily_token_budget
    ):
        raise ProblemError(
            429,
            "ai-daily-budget",
            "Daily budget used",
            "Today's model-token budget is used up; investigations resume tomorrow (UTC).",
        )
    try:
        await rt.read_api.get(f"/api/v1/network/incidents/{body.incident_id}")
    except Exception as exc:
        code = getattr(exc, "code", "")
        if code == "not_found":
            raise ProblemError(
                422,
                "validation",
                "Invalid request",
                errors=[
                    FieldError(
                        field="incident_id",
                        code="not_found",
                        message="No NetGuard incident has this id.",
                    )
                ],
            ) from None
        raise ProblemError(
            502,
            "upstream-unavailable",
            "NetGuard unavailable",
            "The incident could not be read from NetGuard.",
        ) from None
    inv = await rt.store.create(
        body.incident_id,
        rt.engine.name,
        rt.model if rt.engine.name == "claude" else "",
        actor(request, principal),
    )
    rt.launch(inv["id"], body.incident_id)
    return JSONResponse(inv, status_code=202)


@router.get("/investigations")
async def list_investigations(
    request: Request,
    _p: Annotated[Principal, Depends(require(INVESTIGATIONS_READ))],
    incident_id: Annotated[str | None, Query(pattern=UUID.pattern)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> Any:
    return {"items": await runtime(request).store.list(incident_id, limit)}


@router.get("/investigations/{iid}")
async def get_investigation(
    request: Request, iid: str, _p: Annotated[Principal, Depends(require(INVESTIGATIONS_READ))]
) -> Any:
    try:
        return await runtime(request).store.get(check_id(iid, "investigation"))
    except NotFound:
        raise not_found("No investigation has this id.") from None


@router.post("/investigations/{iid}/approve")
async def approve_investigation(
    request: Request,
    iid: str,
    body: Approval,
    principal: Annotated[Principal, Depends(require(REPORTS_APPROVE))],
) -> Any:
    """Attach a validated report to its incident's timeline, as the approving analyst."""
    rt = runtime(request)
    try:
        inv = await rt.store.get(check_id(iid, "investigation"))
    except NotFound:
        raise not_found("No investigation has this id.") from None
    if inv["status"] != "validated" or "approval" in inv:
        raise ProblemError(
            409,
            "conflict",
            "Conflict",
            "Only a validated report that has not been approved yet can be approved.",
        )
    report = inv["report"]
    note = (
        f"AI investigation {iid} approved by {principal.username}: {report['summary']} "
        f"[{len(report['claims'])} claims, every one cited and validated]"
    )
    if body.note.strip():
        note += f" Analyst note: {body.note.strip()}"
    token = bearer_token(request.headers.get("authorization")) or ""
    status, detail = await rt.notes.add(token, inv["incident_id"], note[:4000])
    if status != 200:
        raise ProblemError(
            403 if status == 403 else 502,
            "incident-note-refused",
            "NetGuard refused the note",
            detail or f"NetGuard answered {status}; the report was not approved.",
        )
    try:
        return await rt.store.approve(iid, actor(request, principal), body.note.strip())
    except InvalidState:
        raise ProblemError(
            409, "conflict", "Conflict", "The report was approved meanwhile."
        ) from None


@router.get("/audit")
async def audit(
    request: Request,
    _p: Annotated[Principal, Depends(require(AUDIT_READ))],
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    before: Annotated[int | None, Query(ge=1)] = None,
    resource_type: str = "",
    resource_id: str = "",
) -> Any:
    return await runtime(request).store.audit_page(
        limit=limit, before=before, resource_type=resource_type[:40], resource_id=resource_id[:80]
    )


@router.get("/audit/verify")
async def audit_verify(
    request: Request, _p: Annotated[Principal, Depends(require(AUDIT_READ))]
) -> Any:
    return await runtime(request).store.verify_audit()


def build_runtime(
    settings: Settings, http: httpx.AsyncClient
) -> tuple[Runtime, Store, ClientCredentials]:
    store = Store(settings.database_url)
    tokens = ClientCredentials(
        http, settings.token_url, settings.client_id, settings.client_secret.get_secret_value()
    )
    read_api = ServiceReadAPI(
        http,
        tokens,
        {"/api/v1/network": settings.netguard_url, "/api/v1/cloud": settings.cloud_url},
    )
    engine: Engine = OfflineEngine()
    if settings.anthropic_api_key is not None and settings.anthropic_api_key.get_secret_value():
        engine = ClaudeEngine(
            ClaudeConfig(
                api_key=settings.anthropic_api_key.get_secret_value(),
                model=settings.ai_model,
                base_url=settings.anthropic_base_url,
            ),
            HttpxPost(http),
        )
    rt = Runtime(
        store=store,
        read_api=read_api,
        notes=IncidentNotes(http, settings.netguard_url),
        engine=engine,
        model=settings.ai_model,
        roles=RoleModel.load(settings.permissions_file),
        budget=Budget(
            max_tool_calls=settings.max_tool_calls,
            max_seconds=settings.max_seconds,
            max_input_tokens=settings.max_input_tokens,
            max_output_tokens=settings.max_output_tokens,
        ),
        daily_token_budget=settings.daily_token_budget,
    )
    return rt, store, tokens


def build_app(
    settings: Settings,
    verifier: TokenVerifier | None = None,
    rt: Runtime | None = None,
    checks: dict[str, Callable[[], Awaitable[None]]] | None = None,
) -> FastAPI:
    """Create the application. ``verifier``, ``rt`` and ``checks`` are injectable for tests."""
    http: httpx.AsyncClient | None = None
    store: Store | None = None
    if rt is None:
        http = httpx.AsyncClient()
        rt, store, tokens = build_runtime(settings, http)

        async def service_account() -> None:
            await tokens.token()

        checks = {"postgres": store.ping, "service-account": service_account}

    app = create_app(
        service=SERVICE_NAME,
        version=settings.version,
        title="ParallelF AI Investigator",
        verifier=verifier
        or OIDCTokenVerifier(
            issuer=settings.oidc_issuer,
            jwks_url=settings.oidc_jwks_url,
            audience=settings.oidc_audience,
        ),
        checks=checks,
    )
    app.state.runtime = rt

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if store is not None:
            try:
                interrupted = await store.fail_interrupted()
                if interrupted:
                    logger.warning(
                        "marked interrupted investigations as failed", extra={"count": interrupted}
                    )
            except Exception as exc:
                logger.warning(
                    "could not mark interrupted investigations", extra={"error": str(exc)}
                )
        logger.info("investigator ready", extra={"engine": rt.engine.name, "model": rt.model})
        yield
        for task in list(rt.tasks):
            task.cancel()
        if http is not None:
            await http.aclose()

    app.router.lifespan_context = lifespan
    app.include_router(router)
    return app
