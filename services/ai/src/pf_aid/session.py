"""An investigation in progress: budgets, the step log and what was retrieved."""

from __future__ import annotations

import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pf_aid.evidence import Evidence, digest
from pf_aid.tools import ReadAPI, ToolResult, call


class BudgetExceeded(Exception):
    """The investigation reached one of its limits."""


@dataclass(frozen=True)
class Budget:
    max_tool_calls: int = 15
    max_seconds: float = 120.0
    max_input_tokens: int = 200_000
    max_output_tokens: int = 20_000


@dataclass
class Step:
    seq: int
    kind: str  # "tool" or "model"
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    output_sha256: str = ""
    evidence_ids: list[str] = field(default_factory=list)
    error: str = ""
    duration_ms: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    bytes_sent: int = 0  # to the model provider, for "data sent" accounting


Recorder = Callable[[Step], Awaitable[None]]


async def _discard(_: Step) -> None:
    return None


class Session:
    """Runs tool calls within the budget and remembers every evidence record."""

    def __init__(
        self,
        api: ReadAPI,
        incident_id: str,
        *,
        budget: Budget | None = None,
        record: Recorder = _discard,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.api = api
        self.incident_id = incident_id
        self.budget = budget or Budget()
        self._record = record
        self._clock = clock
        self._start = clock()
        self.steps: list[Step] = []
        self.retrieved: dict[str, Evidence] = {}
        self.tool_calls = 0
        self.input_tokens = 0
        self.output_tokens = 0

    def check(self) -> None:
        if self._clock() - self._start > self.budget.max_seconds:
            raise BudgetExceeded(f"wall-clock limit of {self.budget.max_seconds:.0f} s reached")
        if self.input_tokens > self.budget.max_input_tokens:
            raise BudgetExceeded(f"input-token limit of {self.budget.max_input_tokens} reached")
        if self.output_tokens > self.budget.max_output_tokens:
            raise BudgetExceeded(f"output-token limit of {self.budget.max_output_tokens} reached")

    async def tool(self, name: str, arguments: object) -> ToolResult:
        self.check()
        if self.tool_calls >= self.budget.max_tool_calls:
            raise BudgetExceeded(f"tool-call limit of {self.budget.max_tool_calls} reached")
        self.tool_calls += 1
        began = self._clock()
        result = await call(self.api, name, arguments)
        for ev in result.evidence:
            self.retrieved[ev.id] = ev
        payload = result.payload()
        await self._add(
            Step(
                seq=len(self.steps) + 1,
                kind="tool",
                name=name,
                arguments=arguments if isinstance(arguments, dict) else {},
                output_sha256=digest(payload),
                evidence_ids=[e.id for e in result.evidence],
                error=result.error.message if result.error else "",
                duration_ms=int((self._clock() - began) * 1000),
            )
        )
        return result

    async def model_turn(
        self, name: str, *, input_tokens: int, output_tokens: int, bytes_sent: int, duration_ms: int
    ) -> None:
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        await self._add(
            Step(
                seq=len(self.steps) + 1,
                kind="model",
                name=name,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                bytes_sent=bytes_sent,
                duration_ms=duration_ms,
            )
        )
        self.check()

    async def _add(self, step: Step) -> None:
        self.steps.append(step)
        await self._record(step)


def wrap_untrusted(payload: dict[str, Any]) -> str:
    """Tool output as the model sees it: data between explicit delimiters."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    body = body.replace("</untrusted-tool-output>", "<\\/untrusted-tool-output>")
    return f"<untrusted-tool-output>\n{body}\n</untrusted-tool-output>"
