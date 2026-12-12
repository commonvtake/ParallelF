"""The platform role model, read from pkg/authz/permissions.json.

The Go services embed the same file, so both languages enforce one model.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

INVESTIGATIONS_READ = "ai.investigations.read"
INVESTIGATIONS_RUN = "ai.investigations.run"
REPORTS_APPROVE = "ai.reports.approve"
AUDIT_READ = "ai.audit.read"


class RoleModel:
    def __init__(self, roles: dict[str, frozenset[str]]) -> None:
        self._roles = roles

    @classmethod
    def load(cls, path: str | Path) -> RoleModel:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls({role: frozenset(perms) for role, perms in data["roles"].items()})

    def allowed(self, roles: Iterable[str], permission: str) -> bool:
        return any(permission in self._roles.get(role, frozenset()) for role in roles)
