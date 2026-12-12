"""Runs an engine on a session and decides the investigation's outcome."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from pf_aid.engines import Engine, EngineError
from pf_aid.report import Report
from pf_aid.session import BudgetExceeded, Session
from pf_aid.validator import Validation, validate

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Outcome:
    status: str  # validated, needs_review, budget_exceeded, failed
    report: Report | None = None
    validation: Validation | None = None
    error: str = ""


async def run(engine: Engine, session: Session) -> Outcome:
    try:
        report = await engine.investigate(session)
    except BudgetExceeded as exc:
        return Outcome(status="budget_exceeded", error=str(exc))
    except EngineError as exc:
        return Outcome(status="failed", error=str(exc))
    except Exception as exc:  # an engine bug must not leave the investigation running
        logger.exception("investigation failed")
        return Outcome(status="failed", error=f"internal error: {type(exc).__name__}")
    validation = validate(report, session.retrieved)
    return Outcome(status=validation.status, report=report, validation=validation)
