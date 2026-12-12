"""Investigation engines: who decides which tools to call and writes the report."""

from __future__ import annotations

from typing import Protocol

from pf_aid.report import Report
from pf_aid.session import Session


class EngineError(Exception):
    """The engine could not produce a report (not a budget limit)."""


class Engine(Protocol):
    name: str

    async def investigate(self, session: Session) -> Report:
        """Investigate ``session.incident_id`` using ``session.tool`` and return the report."""
        ...
