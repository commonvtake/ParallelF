"""The investigation report, enforced as the schema of the ``submit_report`` tool."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Level = Literal["low", "medium", "high"]
Severity = Literal["info", "low", "medium", "high", "critical"]
Subsystem = Literal["vpn", "cloud", "netguard", "lab"]

EvidenceRef = Field(pattern=r"^(incident|alert|event|asset|workload):[A-Za-z0-9.:_-]{1,80}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TimelineEntry(_Strict):
    time: str = Field(description="RFC 3339 timestamp taken from the cited evidence")
    event: str = Field(min_length=1, max_length=500)
    evidence: list[str] = Field(min_length=1, max_length=20)


class Entities(_Strict):
    ips: list[str] = Field(default_factory=list, max_length=20)
    ports: list[int] = Field(default_factory=list, max_length=20)
    assets: list[str] = Field(default_factory=list, max_length=20)


class Claim(_Strict):
    id: str = Field(pattern=r"^c[0-9]{1,3}$")
    text: str = Field(min_length=1, max_length=1000)
    evidence: list[str] = Field(default_factory=list, max_length=20)
    entities: Entities = Field(default_factory=Entities)


class Hypothesis(_Strict):
    text: str = Field(min_length=1, max_length=1000)
    supporting_claims: list[str] = Field(min_length=1, max_length=20)
    confidence: Level


class Action(_Strict):
    text: str = Field(min_length=1, max_length=500)
    subsystem: Subsystem
    requires_human: Literal[True] = True


class Report(_Strict):
    summary: str = Field(min_length=1, max_length=1200)
    severity_assessment: Severity
    confidence: Level
    timeline: list[TimelineEntry] = Field(default_factory=list, max_length=50)
    claims: list[Claim] = Field(min_length=1, max_length=40)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=10)
    gaps: list[str] = Field(default_factory=list, max_length=20)
    recommended_actions: list[Action] = Field(default_factory=list, max_length=10)


def report_schema() -> dict[str, Any]:
    """JSON Schema of the report, as given to the model for ``submit_report``."""
    return Report.model_json_schema()
