"""Every route x every identity, generated (threat model #6: a viewer must not escalate).

The route table comes from the services' source (route_table.py), the
permissions each identity holds from GET /api/v1/core/me, and the contract
from OpenAPI. For all 89 API routes:

- the code's routes and the OpenAPI operations are the same set;
- without a token every route answers 401;
- an identity without the route's permission gets 403;
- an identity with it gets past authorization (neither 401 nor 403).

Identities: the owner and viewer users, and the service accounts of pf-labd
(lab-service) and pf-aid (ai-service). Requests use random IDs and empty
bodies, so permitted mutations fail validation or lookup and change nothing;
the test asserts that too.
"""

from __future__ import annotations

import os
import re
import sys
import uuid
from collections import Counter
from pathlib import Path

import httpx
import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from route_table import Route, routes

KEYCLOAK_URL = os.environ.get("PF_KEYCLOAK_URL", "http://localhost:8080")
SPEC = Path(__file__).resolve().parents[2] / "api/openapi/parallelf.v1.yaml"
RANDOM_ID = str(uuid.uuid4())
LAB_ONLY = "covers lab networks and their workloads only"
ROUTES = routes()


def url(route: Route) -> str:
    return re.sub(r"\{\w+\}", RANDOM_ID, route.path)


def call(gateway: httpx.Client, route: Route, headers: dict[str, str]) -> httpx.Response:
    body: dict[str, object] | None = {} if route.method in ("POST", "PUT", "PATCH") else None
    return gateway.request(route.method, url(route), json=body, headers=headers)


def client_credentials(client_id: str, secret_env: str) -> dict[str, str]:
    secret = os.environ.get(secret_env)
    if not secret:
        pytest.fail(f"{secret_env} is not set; run `make test-integration`, which loads .env")
    response = httpx.post(
        f"{KEYCLOAK_URL}/realms/parallelf/protocol/openid-connect/token",
        data={"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret},
        timeout=10,
    )
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture(scope="module")
def identities(
    owner_headers: dict[str, str], viewer_headers: dict[str, str]
) -> dict[str, dict[str, str]]:
    return {
        "owner": owner_headers,
        "viewer": viewer_headers,
        "lab-service": client_credentials("parallelf-labd", "PF_LABD_CLIENT_SECRET"),
        "ai-service": client_credentials("parallelf-aid", "PF_AID_CLIENT_SECRET"),
    }


def test_code_routes_match_the_openapi_contract() -> None:
    spec = yaml.safe_load(SPEC.read_text())
    documented = {
        (method.upper(), re.sub(r"\{\w+\}", "{id}", path))
        for path, item in spec["paths"].items()
        if path.startswith("/api/")
        for method in item
        if method in ("get", "post", "put", "patch", "delete")
    }
    implemented = {(r.method, re.sub(r"\{\w+\}", "{id}", r.path)) for r in ROUTES}
    assert implemented - documented == set(), "routes missing from OpenAPI"
    assert documented - implemented == set(), "OpenAPI operations without a route"
    assert len(implemented) == len(ROUTES) == 89


def test_every_route_requires_a_token(gateway: httpx.Client) -> None:
    wrong = {f"{r.method} {r.path}": call(gateway, r, {}).status_code for r in ROUTES}
    wrong = {k: v for k, v in wrong.items() if v != 401}
    assert wrong == {}, wrong


@pytest.mark.parametrize("identity", ["owner", "viewer", "lab-service", "ai-service"])
def test_every_route_against_the_identitys_permissions(
    gateway: httpx.Client, identities: dict[str, dict[str, str]], identity: str
) -> None:
    headers = identities[identity]
    me = gateway.get("/api/v1/core/me", headers=headers)
    assert me.status_code == 200, me.text
    granted = set(me.json()["permissions"])
    problems: list[str] = []
    outcome: Counter[str] = Counter()
    for r in ROUTES:
        allowed = not r.permissions or bool(granted & set(r.permissions))
        response = call(gateway, r, headers)
        code = response.status_code
        name = f"{r.method} {r.path} ({', '.join(r.permissions) or 'authenticated'})"
        if allowed:
            lab_only = (
                code == 403
                and LAB_ONLY in response.text
                and granted.isdisjoint(set(r.permissions[:-1]))
            )
            if code in (401, 403) and not lab_only:
                problems.append(f"{name}: permitted but answered {code}")
            if r.method != "GET" and 200 <= code < 300:
                problems.append(
                    f"{name}: an empty request with a random ID changed something ({code})"
                )
            outcome["permitted"] += 1
        else:
            if code != 403:
                problems.append(f"{name}: not permitted but answered {code}")
            outcome["refused"] += 1
    assert problems == [], "\n".join(problems)
    assert outcome["permitted"] + outcome["refused"] == len(ROUTES)
    if identity == "viewer":
        writes = [
            r
            for r in ROUTES
            if r.method != "GET" and not (set(r.permissions) & granted) and r.permissions
        ]
        assert len(writes) >= 25, "the viewer should be refused nearly every write"
