from datetime import UTC, datetime

from pf_aid.evidence import Evidence
from pf_aid.report import Report
from pf_aid.validator import validate

T = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
ALERT = Evidence(
    id="alert:a1",
    kind="alert",
    data={},
    times=(T,),
    ips=frozenset({"10.0.0.1", "10.0.0.2"}),
    entities=frozenset({"device:d1"}),
)
EVENT = Evidence(
    id="event:7",
    kind="event",
    data={},
    times=(T,),
    ips=frozenset({"10.0.0.1"}),
    ports=frozenset({22}),
)
RETRIEVED = {e.id: e for e in (ALERT, EVENT)}


def report(**overrides: object) -> Report:
    body: dict[str, object] = {
        "summary": "s",
        "severity_assessment": "medium",
        "confidence": "medium",
        "timeline": [{"time": "2026-12-01T10:00:30Z", "event": "scan", "evidence": ["alert:a1"]}],
        "claims": [
            {
                "id": "c1",
                "text": "scan",
                "evidence": ["alert:a1"],
                "entities": {"ips": ["10.0.0.1"], "assets": ["device:d1"]},
            },
            {"id": "c2", "text": "ssh", "evidence": ["event:7"], "entities": {"ports": [22]}},
        ],
        "hypotheses": [{"text": "recon", "supporting_claims": ["c1", "c2"], "confidence": "low"}],
    }
    body.update(overrides)
    return Report.model_validate(body)


def test_a_fully_cited_report_is_validated() -> None:
    v = validate(report(), RETRIEVED)
    assert v.valid and v.status == "validated", v.problems
    assert v.cited == 3 and v.claims == 2


def test_every_rule_is_enforced() -> None:
    bad = report(
        timeline=[
            {"time": "2026-12-01T10:05:00Z", "event": "late", "evidence": ["alert:a1"]},
            {"time": "yesterday", "event": "vague", "evidence": ["alert:a1"]},
        ],
        claims=[
            {"id": "c1", "text": "invented", "evidence": ["alert:zzz"]},
            {"id": "c2", "text": "uncited", "evidence": []},
            {
                "id": "c3",
                "text": "wrong ip",
                "evidence": ["event:7"],
                "entities": {"ips": ["10.0.0.2"], "ports": [443], "assets": ["workload:w1"]},
            },
        ],
        hypotheses=[{"text": "h", "supporting_claims": ["c9"], "confidence": "low"}],
    )
    v = validate(bad, RETRIEVED)
    rules = sorted((p.where, p.rule) for p in v.problems)
    assert rules == [
        ("claims[c1]", "unknown-evidence"),
        ("claims[c2]", "uncited"),
        ("claims[c3]", "entity-not-in-evidence"),
        ("claims[c3]", "entity-not-in-evidence"),
        ("claims[c3]", "entity-not-in-evidence"),
        ("hypotheses[0]", "unknown-claim"),
        ("timeline[0]", "time-mismatch"),
        ("timeline[1]", "time-mismatch"),
    ]
    assert v.status == "needs_review"
    assert v.unverified_claims() == ["c1", "c2", "c3"]


def test_an_alert_id_is_an_asset_of_its_own_record() -> None:
    r = report(
        claims=[
            {
                "id": "c1",
                "text": "x",
                "evidence": ["alert:a1"],
                "entities": {"assets": ["alert:a1"]},
            }
        ],
        hypotheses=[],
    )
    assert validate(r, RETRIEVED).valid
