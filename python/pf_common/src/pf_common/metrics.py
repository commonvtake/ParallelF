"""Prometheus metrics in the text exposition format (0.0.4), standard library only.

The same names as the Go services (``pf/metrics``): ``pf_http_requests_total``,
``pf_http_request_duration_seconds`` and ``pf_build_info``, so one dashboard
covers every service. Python services serve ``/metrics`` on their own port;
the gateway never routes it, and the port is not published.
"""

from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any

from pf_common.middleware import ASGIApp, Message, Receive, Scope, Send

DEFAULT_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _num(v: float) -> str:
    if math.isinf(v):
        return "+Inf" if v > 0 else "-Inf"
    return repr(float(v)) if v != int(v) else str(int(v))


def _escape(v: str) -> str:
    return v.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(
    names: Sequence[str], values: Sequence[str], extra: tuple[str, str] | None = None
) -> str:
    pairs = [f'{n}="{_escape(v)}"' for n, v in zip(names, values, strict=True)]
    if extra:
        pairs.append(f'{extra[0]}="{_escape(extra[1])}"')
    return "{" + ",".join(pairs) + "}" if pairs else ""


class _Family:
    def __init__(
        self, name: str, help_: str, kind: str, labels: Sequence[str], buckets: Sequence[float] = ()
    ) -> None:
        self.name, self.help, self.kind = name, help_, kind
        self.label_names = tuple(labels)
        self.buckets = tuple(sorted(buckets))
        self.values: dict[tuple[str, ...], Any] = {}
        self.read: Callable[[], float] | None = None
        self.lock = threading.Lock()

    def key(self, values: Sequence[str]) -> tuple[str, ...]:
        if len(values) != len(self.label_names):
            raise ValueError(f"{self.name} takes {len(self.label_names)} labels, got {len(values)}")
        return tuple(values)


class Registry:
    def __init__(self) -> None:
        self._families: dict[str, _Family] = {}

    def _add(self, family: _Family) -> _Family:
        if family.name in self._families:
            raise ValueError(f"duplicate metric {family.name}")
        self._families[family.name] = family
        return family

    def counter(self, name: str, help_: str, *labels: str) -> Counter:
        return Counter(self._add(_Family(name, help_, "counter", labels)))

    def gauge(self, name: str, help_: str, *labels: str) -> Gauge:
        return Gauge(self._add(_Family(name, help_, "gauge", labels)))

    def histogram(
        self, name: str, help_: str, *labels: str, buckets: Sequence[float] = DEFAULT_BUCKETS
    ) -> Histogram:
        return Histogram(self._add(_Family(name, help_, "histogram", labels, buckets)))

    def render(self) -> str:
        out: list[str] = []
        for f in self._families.values():
            with f.lock:
                items = sorted(f.values.items())
            out.append(f"# HELP {f.name} {f.help}\n# TYPE {f.name} {f.kind}\n")
            for key, value in items:
                if f.kind != "histogram":
                    out.append(f"{f.name}{_labels(f.label_names, key)} {_num(value)}\n")
                    continue
                counts, total, count = value
                for ub, n in zip(f.buckets, counts, strict=True):
                    out.append(
                        f"{f.name}_bucket{_labels(f.label_names, key, ('le', _num(ub)))} {n}\n"
                    )
                out.append(
                    f"{f.name}_bucket{_labels(f.label_names, key, ('le', '+Inf'))} {count}\n"
                )
                out.append(f"{f.name}_sum{_labels(f.label_names, key)} {_num(total)}\n")
                out.append(f"{f.name}_count{_labels(f.label_names, key)} {count}\n")
        return "".join(out)


class Counter:
    def __init__(self, family: _Family) -> None:
        self._f = family

    def inc(self, *labels: str, amount: float = 1.0) -> None:
        if amount < 0:
            return
        key = self._f.key(labels)
        with self._f.lock:
            self._f.values[key] = self._f.values.get(key, 0.0) + amount


class Gauge:
    def __init__(self, family: _Family) -> None:
        self._f = family

    def set(self, value: float, *labels: str) -> None:
        key = self._f.key(labels)
        with self._f.lock:
            self._f.values[key] = value


class Histogram:
    def __init__(self, family: _Family) -> None:
        self._f = family

    def observe(self, value: float, *labels: str) -> None:
        key = self._f.key(labels)
        with self._f.lock:
            counts, total, count = self._f.values.get(key, ([0] * len(self._f.buckets), 0.0, 0))
            counts = [
                n + (1 if value <= ub else 0) for n, ub in zip(counts, self._f.buckets, strict=True)
            ]
            self._f.values[key] = (counts, total + value, count + 1)


def route(path: str) -> str:
    """Path → low-cardinality route: ID-like segments become ``{id}`` (same rules as Go)."""

    def is_id(seg: str) -> bool:
        if not seg:
            return False
        if seg.isdigit() or _UUID.match(seg) or (len(seg) >= 16 and _HEX.match(seg)):
            return True
        try:
            ipaddress.ip_address(seg)
        except ValueError:
            return False
        return True

    return "/".join("{id}" if is_id(seg) else seg for seg in path.split("/"))


REGISTRY = Registry()
REQUESTS = REGISTRY.counter(
    "pf_http_requests_total",
    "HTTP requests handled, by listener, method, route and status code.",
    "listener",
    "method",
    "route",
    "code",
)
DURATIONS = REGISTRY.histogram(
    "pf_http_request_duration_seconds",
    "HTTP request latency in seconds, by listener, method and route.",
    "listener",
    "method",
    "route",
)
BUILD_INFO = REGISTRY.gauge(
    "pf_build_info", "Always 1; labels name the service and its version.", "service", "version"
)
START_TIME = REGISTRY.gauge(
    "pf_process_start_time_seconds", "Start time of the process, in Unix seconds."
)
START_TIME.set(time.time())


class MetricsMiddleware:
    """Records the HTTP metrics and answers ``GET /metrics``."""

    def __init__(self, app: ASGIApp, registry: Registry = REGISTRY) -> None:
        self.app = app
        self.registry = registry

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path, method = scope.get("path", ""), scope.get("method", "GET")
        if path == "/metrics" and method == "GET":
            body = self.registry.render().encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"content-type", b"text/plain; version=0.0.4; charset=utf-8")],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        status = 500
        start = time.perf_counter()

        async def capture(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        try:
            await self.app(scope, receive, capture)
        finally:
            r = "unmatched" if status in (404, 405) else route(path)
            REQUESTS.inc("api", method, r, str(status))
            DURATIONS.observe(time.perf_counter() - start, "api", method, r)
