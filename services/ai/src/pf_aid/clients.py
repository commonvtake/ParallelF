"""HTTP clients: pf-aid's own read-only identity, and the analyst's token for approvals."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

import httpx

from pf_aid.tools import ToolError

TIMEOUT = httpx.Timeout(10.0, connect=5.0)


class ClientCredentials:
    """Access tokens of pf-aid's service account (role ai-service), cached until near expiry."""

    def __init__(
        self, http: httpx.AsyncClient, token_url: str, client_id: str, secret: str
    ) -> None:
        self._http, self._url, self._id, self._secret = http, token_url, client_id, secret
        self._token = ""
        self._expires = 0.0

    async def token(self) -> str:
        if self._token and time.monotonic() < self._expires:
            return self._token
        response = await self._http.post(
            self._url,
            data={
                "grant_type": "client_credentials",
                "client_id": self._id,
                "client_secret": self._secret,
            },
            timeout=TIMEOUT,
        )
        if response.status_code != 200:
            raise RuntimeError(f"token endpoint answered {response.status_code}")
        body = response.json()
        self._token = str(body["access_token"])
        self._expires = time.monotonic() + max(int(body.get("expires_in", 60)) - 30, 10)
        return self._token


class ServiceReadAPI:
    """The tool layer's only way out: GET requests to NetGuard and Cloud as ai-service."""

    def __init__(
        self, http: httpx.AsyncClient, tokens: ClientCredentials, upstreams: Mapping[str, str]
    ) -> None:
        self._http = http
        self._tokens = tokens
        self._upstreams = dict(upstreams)  # "/api/v1/network" -> base URL

    async def get(self, path: str, params: Mapping[str, str | int] | None = None) -> Any:
        base = next(
            (url for prefix, url in self._upstreams.items() if path.startswith(prefix + "/")), None
        )
        if base is None:
            raise ToolError("not_allowed", "this path is not readable by the investigator")
        try:
            response = await self._http.get(
                base + path,
                params=dict(params or {}),
                headers={"Authorization": f"Bearer {await self._tokens.token()}"},
                timeout=TIMEOUT,
            )
        except httpx.HTTPError as exc:
            raise ToolError(
                "upstream_unavailable", f"the service could not be reached ({type(exc).__name__})"
            ) from None
        if response.status_code == 404:
            raise ToolError("not_found", "no such resource")
        if response.status_code == 403:
            raise ToolError("forbidden", "the investigator may not read this")
        if response.status_code != 200:
            raise ToolError("upstream_error", f"the service answered {response.status_code}")
        return response.json()


class IncidentNotes:
    """Adds an approved report to an incident's timeline with the approving analyst's own token.

    NetGuard checks that analyst's permission (network.alerts.triage); pf-aid's
    service account cannot write anything.
    """

    def __init__(self, http: httpx.AsyncClient, netguard_url: str) -> None:
        self._http, self._base = http, netguard_url

    async def add(self, user_token: str, incident_id: str, note: str) -> tuple[int, str]:
        response = await self._http.patch(
            f"{self._base}/api/v1/network/incidents/{incident_id}",
            json={"note": note},
            headers={"Authorization": f"Bearer {user_token}"},
            timeout=TIMEOUT,
        )
        detail = ""
        if response.status_code != 200:
            try:
                detail = str(response.json().get("detail", ""))
            except ValueError:
                detail = ""
        return response.status_code, detail


class HttpxPost:
    """The Claude engine's transport."""

    def __init__(self, http: httpx.AsyncClient) -> None:
        self._http = http

    async def post(
        self, url: str, headers: Mapping[str, str], body: dict[str, Any]
    ) -> tuple[int, Mapping[str, str], Any]:
        try:
            response = await self._http.post(
                url, headers=dict(headers), json=body, timeout=httpx.Timeout(90.0, connect=10.0)
            )
        except httpx.HTTPError as exc:
            return 599, {}, {"error": {"message": f"transport error ({type(exc).__name__})"}}
        try:
            data = response.json()
        except ValueError:
            data = None
        return response.status_code, dict(response.headers), data
