import asyncio
from typing import Any

from pf_common.metrics import MetricsMiddleware, Registry, route


def test_exposition_matches_the_go_format() -> None:
    r = Registry()
    c = r.counter("t_requests_total", "Requests.", "code")
    c.inc("200")
    c.inc("200", amount=2)
    c.inc("500", amount=-1)  # ignored
    r.gauge("t_temp", "Temperature.", "room").set(21.5, 'a"b')
    h = r.histogram("t_seconds", "Latency.", "route", buckets=(1.0, 0.1))
    for v in (0.05, 0.5, 5):
        h.observe(v, "/x")
    assert r.render() == (
        "# HELP t_requests_total Requests.\n# TYPE t_requests_total counter\n"
        't_requests_total{code="200"} 3\n'
        "# HELP t_temp Temperature.\n# TYPE t_temp gauge\n"
        't_temp{room="a\\"b"} 21.5\n'
        "# HELP t_seconds Latency.\n# TYPE t_seconds histogram\n"
        't_seconds_bucket{route="/x",le="0.1"} 1\n'
        't_seconds_bucket{route="/x",le="1"} 2\n'
        't_seconds_bucket{route="/x",le="+Inf"} 3\n'
        't_seconds_sum{route="/x"} 5.55\n'
        't_seconds_count{route="/x"} 3\n'
    )


def test_route_labels_stay_low_cardinality() -> None:
    assert (
        route("/api/v1/ai/investigations/0190a5a4-1b2c-7d3e-8f90-a1b2c3d4e5f6")
        == "/api/v1/ai/investigations/{id}"
    )
    assert route("/api/v1/network/assets/10.0.0.1") == "/api/v1/network/assets/{id}"
    assert route("/api/v1/ai/info") == "/api/v1/ai/info"


def test_middleware_records_requests_and_serves_metrics() -> None:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        status = 200 if scope["path"].startswith("/ok") else 404
        await send({"type": "http.response.start", "status": status, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    mw = MetricsMiddleware(app)  # type: ignore[arg-type]
    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    async def receive() -> dict[str, Any]:
        return {"type": "http.request"}

    async def run() -> None:
        for path in ("/ok/42", "/ok/43", "/nope/zzz", "/metrics"):
            await mw({"type": "http", "path": path, "method": "GET"}, receive, send)

    asyncio.run(run())
    body = sent[-1]["body"].decode()
    assert (
        'pf_http_requests_total{listener="api",method="GET",route="/ok/{id}",code="200"} 2' in body
    )
    assert (
        'pf_http_requests_total{listener="api",method="GET",route="unmatched",code="404"} 1' in body
    )
    assert "pf_process_start_time_seconds" in body
