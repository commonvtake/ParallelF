"""Evidence records: what a tool returned, in a form the validator can check.

Every record has a stable ID (``alert:<uuid>``, ``event:<id>``,
``incident:<uuid>``, ``asset:<ip>``, ``workload:<uuid>``), the timestamps,
IP addresses, ports and entity IDs it contains, and the allowlisted fields
that were shown to the investigator.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

EVIDENCE_KINDS = ("incident", "alert", "event", "asset", "workload")


def evidence_id(kind: str, key: str) -> str:
    if kind not in EVIDENCE_KINDS:
        raise ValueError(f"unknown evidence kind {kind!r}")
    return f"{kind}:{key}"


def parse_time(value: object) -> datetime | None:
    """An RFC 3339 timestamp, or None when ``value`` is not one."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


@dataclass(frozen=True)
class Evidence:
    """One record a tool returned during an investigation."""

    id: str
    kind: str
    data: dict[str, Any]
    times: tuple[datetime, ...] = ()
    ips: frozenset[str] = field(default_factory=frozenset)
    ports: frozenset[int] = field(default_factory=frozenset)
    entities: frozenset[str] = field(default_factory=frozenset)

    def view(self) -> dict[str, Any]:
        """What the investigator sees: the ID and the allowlisted fields."""
        return {"evidence_id": self.id, **self.data}


def digest(value: object) -> str:
    """SHA-256 of a JSON value in canonical form, for the step log."""
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(raw).hexdigest()
