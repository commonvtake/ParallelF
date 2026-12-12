"""Deterministic citation validator (no model involved).

A report is ``validated`` only when:

1. every evidence ID it cites was returned by a tool during this investigation;
2. every entity a claim names (IP, port, asset) appears in one of its cited records;
3. every timeline time is within 60 seconds of a time in its cited records;
4. every claim cites evidence, and every hypothesis refers to existing claims.

Anything else makes it ``needs_review``, with each problem listed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import timedelta

from pf_aid.evidence import Evidence, parse_time
from pf_aid.report import Report

TIME_TOLERANCE = timedelta(seconds=60)


@dataclass(frozen=True)
class Problem:
    where: str  # "claims[c2]", "timeline[0]", "hypotheses[1]"
    rule: str  # unknown-evidence, uncited, entity-not-in-evidence, time-mismatch, unknown-claim
    detail: str


@dataclass(frozen=True)
class Validation:
    problems: tuple[Problem, ...] = field(default_factory=tuple)
    cited: int = 0
    claims: int = 0

    @property
    def valid(self) -> bool:
        return not self.problems

    @property
    def status(self) -> str:
        return "validated" if self.valid else "needs_review"

    def unverified_claims(self) -> list[str]:
        return sorted(
            {p.where[len("claims[") : -1] for p in self.problems if p.where.startswith("claims[")}
        )


def validate(report: Report, retrieved: Mapping[str, Evidence]) -> Validation:
    problems: list[Problem] = []
    cited = 0

    def known(where: str, refs: list[str]) -> list[Evidence]:
        found = []
        for ref in refs:
            ev = retrieved.get(ref)
            if ev is None:
                problems.append(
                    Problem(where, "unknown-evidence", f"{ref} was not returned by any tool")
                )
            else:
                found.append(ev)
        return found

    claim_ids = set()
    for claim in report.claims:
        where = f"claims[{claim.id}]"
        if claim.id in claim_ids:
            problems.append(Problem(where, "duplicate-claim", "claim IDs must be unique"))
        claim_ids.add(claim.id)
        if not claim.evidence:
            problems.append(Problem(where, "uncited", "the claim cites no evidence"))
            continue
        records = known(where, claim.evidence)
        cited += len(claim.evidence)
        ips = set().union(*(r.ips for r in records)) if records else set()
        ports = set().union(*(r.ports for r in records)) if records else set()
        assets = set().union(*(r.entities | {r.id} for r in records)) if records else set()
        for ip in claim.entities.ips:
            if ip not in ips:
                problems.append(
                    Problem(
                        where, "entity-not-in-evidence", f"IP {ip} is not in the cited evidence"
                    )
                )
        for port in claim.entities.ports:
            if port not in ports:
                problems.append(
                    Problem(
                        where, "entity-not-in-evidence", f"port {port} is not in the cited evidence"
                    )
                )
        for asset in claim.entities.assets:
            if asset not in assets:
                problems.append(
                    Problem(
                        where, "entity-not-in-evidence", f"{asset} is not in the cited evidence"
                    )
                )

    for i, entry in enumerate(report.timeline):
        where = f"timeline[{i}]"
        records = known(where, entry.evidence)
        cited += len(entry.evidence)
        when = parse_time(entry.time)
        if when is None:
            problems.append(
                Problem(where, "time-mismatch", f"{entry.time!r} is not an RFC 3339 timestamp")
            )
            continue
        times = [t for r in records for t in r.times]
        if records and not any(abs(when - t) <= TIME_TOLERANCE for t in times):
            problems.append(
                Problem(
                    where, "time-mismatch", f"{entry.time} is not within 60 s of its cited evidence"
                )
            )

    for i, hypothesis in enumerate(report.hypotheses):
        for ref in hypothesis.supporting_claims:
            if ref not in claim_ids:
                problems.append(
                    Problem(
                        f"hypotheses[{i}]", "unknown-claim", f"{ref} is not a claim in this report"
                    )
                )

    return Validation(problems=tuple(problems), cited=cited, claims=len(report.claims))
