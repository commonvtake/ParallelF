#!/usr/bin/env python3
"""End-to-end check of ParallelF observability.

    make obs-up && make verify-obs

Checks that Prometheus scrapes every platform service, that HTTP metrics
and the domain gauges arrive, that the alert rules are loaded, and that
Grafana has its data source and dashboards from the repository. It then
stops pf-cloudd, waits for the ServiceDown alert to fire, starts it again
and waits for the alert to resolve. Standard library only.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_vpn as v

PROMETHEUS = os.environ.get("PF_PROMETHEUS_URL", "http://localhost:9090")
GRAFANA = os.environ.get("PF_GRAFANA_URL", "http://localhost:3001")
SERVICES = ["ai", "cloud", "core", "gateway", "lab", "netguard", "vpn"]
COMPOSE = ["docker", "compose", "--env-file", ".env", "-f", "deploy/compose/compose.yaml"]
ROOT = Path(__file__).resolve().parents[2]


def get(url: str, auth: str | None = None) -> Any:
    req = urllib.request.Request(url)
    if auth:
        req.add_header("Authorization", "Basic " + base64.b64encode(auth.encode()).decode())
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def query(expr: str) -> list[dict[str, Any]]:
    body = get(f"{PROMETHEUS}/api/v1/query?" + urllib.parse.urlencode({"query": expr}))
    result: list[dict[str, Any]] = body["data"]["result"]
    return result


def wait(what: str, check: Any, timeout: float, every: float = 3) -> float:
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        try:
            if check():
                return time.monotonic() - start
        except OSError:
            pass
        time.sleep(every)
    v.fail(f"timed out after {timeout:.0f}s waiting for {what}")


def compose(*args: str) -> None:
    subprocess.run([*COMPOSE, *args], cwd=ROOT, check=True, capture_output=True)


def healthy(service: str) -> bool:
    ids = subprocess.run(
        [*COMPOSE, "ps", "-q", service], cwd=ROOT, capture_output=True, text=True
    ).stdout.split()
    out = subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Health.Status}}", *ids],
        capture_output=True,
        text=True,
    )
    return bool(ids) and out.stdout.strip() == "healthy"


def service_down_alert(state: str) -> bool:
    alerts = get(f"{PROMETHEUS}/api/v1/alerts")["data"]["alerts"]
    return any(
        a["labels"].get("alertname") == "ServiceDown"
        and a["labels"].get("service") == "cloud"
        and a["state"] == state
        for a in alerts
    )


def main() -> None:
    print("Scraping")
    took = wait(
        "every service up",
        lambda: (
            sorted(r["metric"]["service"] for r in query('up{job="platform"} == 1')) == SERVICES
        ),
        120,
    )
    v.ok(
        f"all {len(SERVICES)} platform services scraped (up == 1) after {took:.0f}s: "
        f"{', '.join(SERVICES)}"
    )

    for _ in range(5):
        v.expect("GET", "/api/v1/core/me", 200)
        v.expect("GET", "/api/v1/ai/info", 200)
    expr = 'sum by (service) (pf_http_requests_total{route=~"/api/v1/core/me|/api/v1/ai/info"})'
    wait(
        "request metrics",
        lambda: {r["metric"]["service"] for r in query(expr)} >= {"gateway", "core", "ai"},
        60,
    )
    # A rate needs two scrapes that differ: keep the traffic going until one lands.
    p95: list[dict[str, Any]] = []

    def latency() -> bool:
        nonlocal p95
        v.expect("GET", "/api/v1/core/me", 200)
        p95 = query(
            "histogram_quantile(0.95, sum by (le) (rate(pf_http_request_duration_seconds_bucket"
            '{service="gateway",route="/api/v1/core/me"}[1m])))'
        )
        return bool(p95) and p95[0]["value"][1] not in ("NaN", "")

    wait("a gateway latency histogram", latency, 90, 2)
    v.ok(
        f"request counters from gateway, core and ai; gateway p95 for /api/v1/core/me "
        f"{float(p95[0]['value'][1]) * 1000:.0f} ms"
    )
    gauges = [
        "pf_netguard_open_alerts",
        "pf_netguard_open_critical_alerts",
        "pf_lab_environments_active",
    ]
    missing = [g for g in gauges if not query(g)]
    if missing:
        v.fail(f"domain gauges missing: {missing}")
    ai = query("sum(pf_ai_investigations_total)")
    v.ok(
        f"domain gauges present ({', '.join(gauges)})"
        + (f"; {float(ai[0]['value'][1]):.0f} AI investigations counted" if ai else "")
    )

    print("Rules")
    groups = get(f"{PROMETHEUS}/api/v1/rules")["data"]["groups"]
    rules = [r for g in groups for r in g["rules"]]
    bad = [r["name"] for r in rules if r.get("health") != "ok"]
    if len(rules) != 7 or bad:
        v.fail(f"expected 7 healthy rules, got {len(rules)} (unhealthy: {bad})")
    v.ok(f"{len(rules)} alert rules loaded and healthy: {', '.join(r['name'] for r in rules)}")

    print("Grafana")
    auth = f"admin:{os.environ.get('PF_GRAFANA_ADMIN_PASSWORD', '')}"
    wait("Grafana", lambda: get(f"{GRAFANA}/api/health")["database"] == "ok", 90)
    ds = get(f"{GRAFANA}/api/datasources/uid/prometheus/health", auth)
    if ds.get("status") != "OK":
        v.fail(f"Grafana cannot query Prometheus: {ds}")
    found = sorted(d["uid"] for d in get(f"{GRAFANA}/api/search?tag=parallelf", auth))
    if found != ["pf-api-red", "pf-overview", "pf-security"]:
        v.fail(f"provisioned dashboards: {found}")
    v.ok(f"data source healthy; dashboards provisioned from the repository: {', '.join(found)}")

    print("Alerting")
    compose("stop", "cloud")
    try:
        took = wait("ServiceDown for cloud to fire", lambda: service_down_alert("firing"), 240, 5)
        v.ok(f"pf-cloudd stopped: ServiceDown fired after {took:.0f}s")
    finally:
        compose("start", "cloud")
    wait("pf-cloudd healthy", lambda: healthy("cloud"), 120)
    took = wait(
        "ServiceDown to resolve",
        lambda: not service_down_alert("firing") and not service_down_alert("pending"),
        180,
        5,
    )
    v.ok(f"pf-cloudd started again: the alert resolved after {took:.0f}s")
    print(f"\n{v.passed} passed, 0 failed")


if __name__ == "__main__":
    main()
