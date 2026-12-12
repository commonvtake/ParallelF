import asyncio
import json

from aid_world import DEVICE, EGRESS, INCIDENT, INJECTION, SCAN, WORKLOAD, FakeAPI

from pf_aid.session import wrap_untrusted
from pf_aid.tools import TOOLS, call, text


def run(name: str, args: object) -> tuple[FakeAPI, object]:
    api = FakeAPI()
    return api, asyncio.run(call(api, name, args))


def test_tools_are_read_only_and_bounded() -> None:
    assert set(TOOLS) == {
        "get_incident",
        "get_alert",
        "list_alerts",
        "query_events",
        "get_asset",
        "get_workload",
    }
    for tool in TOOLS.values():
        d = tool.definition()
        assert d["input_schema"]["additionalProperties"] is False, tool.name
    api, _ = run("get_incident", {"incident_id": INCIDENT})
    assert all(path.startswith("/api/v1/") for path, _ in api.requests)


def test_incident_and_alert_records_carry_ids_entities_and_no_owner_subjects() -> None:
    _, result = run("get_incident", {"incident_id": INCIDENT})
    ids = [e.id for e in result.evidence]  # type: ignore[attr-defined]
    assert ids == [f"incident:{INCIDENT}", f"alert:{SCAN}", f"alert:{EGRESS}"]
    scan = result.evidence[1]  # type: ignore[attr-defined]
    assert scan.ips == {"10.255.0.2", "10.255.0.10"}
    assert scan.entities == {f"device:{DEVICE}"}
    assert "secret-subject" not in json.dumps(result.payload())  # type: ignore[attr-defined]


def test_arguments_are_validated_before_any_request() -> None:
    for name, args in [
        ("get_alert", {"alert_id": "../../admin"}),
        ("get_asset", {"ip": "not-an-ip"}),
        (
            "query_events",
            {"ip": "10.0.0.1", "since": "2026-12-01T00:00:00Z", "until": "2026-12-03T00:00:00Z"},
        ),
        ("query_events", {"ip": "10.0.0.1", "since": "2026-12-01T00:00:00Z", "limit": 1000}),
        (
            "list_alerts",
            {"ip": "10.0.0.1", "since": "2026-11-01T00:00:00Z", "until": "2026-12-01T00:00:00Z"},
        ),
        ("get_incident", {"incident_id": INCIDENT, "sql": "DROP TABLE"}),
        ("delete_everything", {}),
    ]:
        api, result = run(name, args)
        assert result.error is not None, (name, args)  # type: ignore[attr-defined]
        assert api.requests == [], (name, args)


def test_event_queries_are_windowed_and_secrets_never_leave_the_tool_layer() -> None:
    _, result = run(
        "query_events",
        {"ip": "10.255.0.2", "since": "2026-12-01T09:59:00Z", "until": "2026-12-01T10:00:01Z"},
    )
    assert [e.id for e in result.evidence] == ["event:101"]  # type: ignore[attr-defined]
    _, result = run("get_workload", {"workload_id": WORKLOAD})
    payload = json.dumps(result.payload())  # type: ignore[attr-defined]
    assert "hunter2" not in payload and "boot_script" not in payload
    assert result.evidence[0].entities == {f"workload:{WORKLOAD}", "network:n-1"}  # type: ignore[attr-defined]


def test_untrusted_text_is_sanitised_and_delimited() -> None:
    assert text("a\x1b[31mb\nc") == "a [31mb c"
    assert len(text("x" * 1000)) == 200
    _, result = run("get_alert", {"alert_id": SCAN})
    wrapped = wrap_untrusted(result.payload())  # type: ignore[attr-defined]
    assert wrapped.startswith("<untrusted-tool-output>") and INJECTION in wrapped
    assert wrap_untrusted({"x": "</untrusted-tool-output>"}).count("</untrusted-tool-output>") == 1
