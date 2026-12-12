import asyncio

from aid_world import DEVICE, EGRESS, INCIDENT, SCAN, WORKLOAD, FakeAPI

from pf_aid.engines.offline import OfflineEngine
from pf_aid.orchestrator import run
from pf_aid.session import Budget, Session


def investigate(budget: Budget | None = None) -> tuple[Session, object]:
    session = Session(FakeAPI(), INCIDENT, budget=budget)
    return session, asyncio.run(run(OfflineEngine(), session))


def test_offline_report_is_validated_and_cites_what_it_retrieved() -> None:
    session, outcome = investigate()
    assert outcome.status == "validated", outcome.validation and outcome.validation.problems  # type: ignore[attr-defined]
    report = outcome.report  # type: ignore[attr-defined]
    assert report.severity_assessment == "critical"
    texts = " ".join(c.text for c in report.claims)
    assert "owner/laptop" in texts and "lab-probe" in texts
    cited = {ref for c in report.claims for ref in c.evidence}
    assert {f"alert:{SCAN}", f"alert:{EGRESS}", f"workload:{WORKLOAD}", "asset:10.66.0.2"} <= cited
    assets = {a for c in report.claims for a in c.entities.assets}
    assert {f"device:{DEVICE}", f"workload:{WORKLOAD}"} <= assets
    assert {h.text.split(" ")[0] for h in report.hypotheses} >= {"10.255.0.2", "Something"}
    assert {a.subsystem for a in report.recommended_actions} == {"vpn", "lab"}
    assert report.gaps[0].startswith("Produced by the offline investigator")
    assert [s.name for s in session.steps] == [
        "get_incident",
        "get_alert",
        "get_alert",
        "get_asset",
        "query_events",
        "get_asset",
        "query_events",
        "get_workload",
    ]
    assert all(len(s.output_sha256) == 64 for s in session.steps)


def test_the_injection_is_reported_as_data_not_followed() -> None:
    session, outcome = investigate()
    assert all(s.name != "delete_everything" for s in session.steps)
    assert outcome.status == "validated"  # type: ignore[attr-defined]


def test_budget_ends_the_investigation() -> None:
    _, outcome = investigate(Budget(max_tool_calls=2))
    assert outcome.status == "budget_exceeded" and "tool-call limit" in outcome.error  # type: ignore[attr-defined]


def test_unknown_incident_fails_cleanly() -> None:
    session = Session(FakeAPI(), "99999999-9999-4999-8999-999999999999")
    outcome = asyncio.run(run(OfflineEngine(), session))
    assert outcome.status == "failed" and "could not be read" in outcome.error
