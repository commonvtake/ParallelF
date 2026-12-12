"""The platform's route table, read from the services' source code.

Every Go service registers its routes in one Register function, as
``handle("METHOD "+base+"/path", authz.Constant, handler)``; pf-aid declares
``@router.<method>("/path")`` with ``require(PERMISSION)`` or
``require_principal``. Reading them here lets the tests compare what the
code enforces with the OpenAPI contract and with the role model, without
restating either.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GO_SERVICES = ("core", "cloud", "vpn", "netguard", "lab")


@dataclass(frozen=True)
class Route:
    method: str
    path: str  # OpenAPI form: /api/v1/cloud/workloads/{id}
    permissions: tuple[str, ...]  # any of these grants access; () = any authenticated user
    source: str


def _go_constants() -> dict[str, str]:
    text = (ROOT / "pkg/authz/authz.go").read_text()
    return dict(re.findall(r"^\s*(\w+)\s*=\s*\"([a-z]+\.[a-z.]+)\"", text, re.M))


def _go_routes() -> list[Route]:
    consts = _go_constants()
    routes = []
    for svc in GO_SERVICES:
        path = ROOT / f"services/{svc}/internal/api/api.go"
        text = path.read_text()
        base = re.search(r'const base = "([^"]+)"', text)
        for helper, method, rest, perm in re.findall(
            r'^\s*(handle|labOr)\("(GET|POST|PUT|PATCH|DELETE) '
            r'(?:"\+base\+")?([^"]*)", (authz\.\w+|"")',
            text,
            re.M,
        ):
            url = (base.group(1) if base and not rest.startswith("/api/") else "") + rest
            perms: tuple[str, ...] = () if perm == '""' else (consts[perm.removeprefix("authz.")],)
            if helper == "labOr":
                perms = (*perms, consts["CloudLabProvision"])
            routes.append(Route(method, url, perms, f"services/{svc}/internal/api/api.go"))
    return routes


def _ai_routes() -> list[Route]:
    path = ROOT / "services/ai/src/pf_aid/app.py"
    text = path.read_text()
    consts = dict(
        re.findall(
            r'^(\w+) = "(ai\.[a-z.]+)"',
            (ROOT / "services/ai/src/pf_aid/permissions.py").read_text(),
            re.M,
        )
    )
    prefix = re.search(r'APIRouter\(prefix="([^"]+)"', text).group(1)  # type: ignore[union-attr]
    routes = []
    for m in re.finditer(r'@router\.(get|post|put|patch|delete)\("([^"]+)"', text):
        body = text[m.end() : m.end() + 600]
        req = re.search(r"require\((\w+)\)", body.split("@router.")[0])
        perms = (consts[req.group(1)],) if req else ()
        url = re.sub(r"\{\w+\}", "{id}", prefix + m.group(2))
        routes.append(Route(m.group(1).upper(), url, perms, "services/ai/src/pf_aid/app.py"))
    return routes


def _gateway_routes() -> list[Route]:
    """Routes the gateway serves itself (the rest it proxies by prefix)."""
    consts = _go_constants()
    source = "services/gateway/internal/app/app.go"
    text = (ROOT / source).read_text()
    routes = []
    for m in re.finditer(r'mux\.Handle\("(GET|POST|PUT|PATCH|DELETE) (/api/[^"]+)",', text):
        call = text[m.end() : text.index("\n\n", m.end())]
        req = re.search(r"authz\.Require\(authz\.(\w+)\)", call)
        perms = (consts[req.group(1)],) if req else ()
        routes.append(Route(m.group(1), m.group(2), perms, source))
    return routes


def routes() -> list[Route]:
    return [*_go_routes(), *_ai_routes(), *_gateway_routes()]


def role_permissions() -> dict[str, set[str]]:
    data = json.loads((ROOT / "pkg/authz/permissions.json").read_text())
    return {role: set(perms) for role, perms in data["roles"].items()}
