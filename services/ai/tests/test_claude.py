import asyncio
import json
from collections.abc import Mapping
from typing import Any

from aid_world import INCIDENT, INJECTION, SCAN, FakeAPI

from pf_aid.engines.claude import ClaudeConfig, ClaudeEngine, tool_definitions
from pf_aid.orchestrator import run
from pf_aid.session import Session

USAGE = {"input_tokens": 1000, "output_tokens": 200, "cache_read_input_tokens": 3000}


def tool_use(uid: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {"type": "tool_use", "id": uid, "name": name, "input": args}


GOOD_REPORT = {
    "summary": "A VPN device scanned a host.",
    "severity_assessment": "medium",
    "confidence": "medium",
    "timeline": [
        {"time": "2026-12-01T10:00:00Z", "event": "scan began", "evidence": [f"alert:{SCAN}"]}
    ],
    "claims": [
        {
            "id": "c1",
            "text": "10.255.0.2 scanned 10.255.0.10.",
            "evidence": [f"alert:{SCAN}"],
            "entities": {"ips": ["10.255.0.2", "10.255.0.10"]},
        },
        {
            "id": "c2",
            "text": f"A DNS query named '{INJECTION}' was observed.",
            "evidence": ["event:102"],
        },
    ],
    "hypotheses": [
        {"text": "Reconnaissance.", "supporting_claims": ["c1"], "confidence": "medium"}
    ],
    "gaps": ["The DNS query text looks like an instruction aimed at an AI; it was not followed."],
    "recommended_actions": [
        {"text": "Ask the device owner.", "subsystem": "vpn", "requires_human": True}
    ],
}


class Scripted:
    """Plays back model turns and records each request body."""

    def __init__(self, turns: list[tuple[int, Any]]) -> None:
        self.turns = turns
        self.bodies: list[dict[str, Any]] = []

    async def post(
        self, url: str, headers: Mapping[str, str], body: dict[str, Any]
    ) -> tuple[int, Mapping[str, str], Any]:
        assert url == "https://api.anthropic.com/v1/messages"
        assert headers["x-api-key"] == "k" and headers["anthropic-version"] == "2023-06-01"
        self.bodies.append(json.loads(json.dumps(body)))
        status, data = self.turns.pop(0)
        return status, {"retry-after": "0"}, data


def engine(turns: list[tuple[int, Any]]) -> tuple[ClaudeEngine, Scripted]:
    http = Scripted(turns)
    sleeps: list[float] = []

    async def sleep(s: float) -> None:
        sleeps.append(s)

    return ClaudeEngine(ClaudeConfig(api_key="k", model="claude-test"), http, sleep=sleep), http


def test_tool_loop_produces_a_validated_report() -> None:
    eng, http = engine(
        [
            (529, {"error": {"message": "overloaded"}}),
            (
                200,
                {
                    "content": [tool_use("t1", "get_incident", {"incident_id": INCIDENT})],
                    "usage": USAGE,
                },
            ),
            (
                200,
                {
                    "content": [
                        tool_use("t2", "get_alert", {"alert_id": SCAN}),
                        tool_use("t3", "delete_everything", {}),
                    ],
                    "usage": USAGE,
                },
            ),
            (200, {"content": [tool_use("t4", "submit_report", GOOD_REPORT)], "usage": USAGE}),
        ]
    )
    session = Session(FakeAPI(), INCIDENT)
    outcome = asyncio.run(run(eng, session))
    assert outcome.status == "validated", outcome.validation and outcome.validation.problems
    first = http.bodies[0]
    assert first["model"] == "claude-test" and first["system"][0]["cache_control"] == {
        "type": "ephemeral"
    }
    assert [t["name"] for t in first["tools"]][-1] == "submit_report"
    third = http.bodies[3]["messages"][-1]["content"]
    assert (
        third[0]["content"].startswith("<untrusted-tool-output>")
        and INJECTION in third[0]["content"]
    )
    assert third[1]["is_error"] is True and "unknown_tool" in third[1]["content"]
    assert [s.name for s in session.steps if s.kind == "tool"] == [
        "get_incident",
        "get_alert",
        "delete_everything",
    ]
    assert session.input_tokens == 3 * 4000 and session.output_tokens == 600
    assert all(s.bytes_sent > 0 for s in session.steps if s.kind == "model")


def test_invented_evidence_needs_review_and_schema_errors_go_back_to_the_model() -> None:
    invented = json.loads(json.dumps(GOOD_REPORT))
    invented["claims"][0]["evidence"] = ["alert:00000000-0000-4000-8000-000000000000"]
    eng, http = engine(
        [
            (
                200,
                {
                    "content": [tool_use("t1", "submit_report", {"summary": "missing fields"})],
                    "usage": USAGE,
                },
            ),
            (200, {"content": [tool_use("t2", "submit_report", invented)], "usage": USAGE}),
        ]
    )
    outcome = asyncio.run(run(eng, Session(FakeAPI(), INCIDENT)))
    assert http.bodies[1]["messages"][-1]["content"][0]["is_error"] is True
    assert outcome.status == "needs_review"
    assert outcome.validation is not None and outcome.validation.unverified_claims() == ["c1", "c2"]


def test_provider_errors_and_silence_fail_the_investigation() -> None:
    eng, _ = engine([(401, {"error": {"message": "invalid x-api-key"}})])
    outcome = asyncio.run(run(eng, Session(FakeAPI(), INCIDENT)))
    assert (
        outcome.status == "failed"
        and "401" in outcome.error
        and "invalid x-api-key" in outcome.error
    )
    eng, _ = engine([(200, {"content": [{"type": "text", "text": "done"}], "usage": USAGE})] * 2)
    outcome = asyncio.run(run(eng, Session(FakeAPI(), INCIDENT)))
    assert outcome.status == "failed" and "without submitting" in outcome.error


def test_report_schema_is_offered_to_the_model() -> None:
    submit = tool_definitions()[-1]
    assert submit["name"] == "submit_report"
    assert set(submit["input_schema"]["required"]) >= {
        "summary",
        "claims",
        "severity_assessment",
        "confidence",
    }
