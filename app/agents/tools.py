"""Allow-listed, read-only tools the analyst agent may call.

There is deliberately no shell, no HTTP client and no write path here: the worst
a successful prompt injection can do is read data the incident already contains.
"""

from __future__ import annotations

import json
from typing import Any

from ..db import connect
from .mitre import lookup


class ToolBox:
    ALLOWED = ("query_events", "get_process_tree", "lookup_mitre", "get_asset")

    ASSETS = {
        "linux-lab": {"role": "build server", "owner": "platform", "os": "Ubuntu 24.04", "criticality": "medium"},
        "WIN-DESK": {"role": "IIS web server", "owner": "web", "os": "Windows Server 2022", "criticality": "high"},
        "honeypot-01": {"role": "SSH honeypot", "owner": "soc", "os": "Debian", "criticality": "low"},
    }

    def __init__(self, incident_events: list[dict[str, Any]] | None = None) -> None:
        self._incident_events = incident_events or []

    # -- tools -------------------------------------------------------------
    def query_events(self, limit: int = 50, **filters: Any) -> list[dict[str, Any]]:
        if self._incident_events:
            rows = self._incident_events
            for field, value in filters.items():
                rows = [r for r in rows if str(r.get(field)) == str(value)]
            return rows[:limit]
        with connect() as conn:
            rows = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,))]
        return rows

    def get_process_tree(self, host: str, process: str | None = None) -> list[dict[str, Any]]:
        chain: list[dict[str, Any]] = []
        current = process
        for _ in range(6):  # bounded walk, no recursion
            match = next(
                (e for e in self._incident_events if e.get("host") == host and e.get("process") == current),
                None,
            )
            if not match:
                break
            chain.append({"process": match.get("process"), "parent": match.get("parent"),
                          "cmdline": match.get("cmdline"), "ts": match.get("ts")})
            current = match.get("parent")
        return chain

    def lookup_mitre(self, technique: str) -> dict[str, Any] | None:
        hit = lookup(technique)
        return hit.model_dump() if hit else None

    def get_asset(self, host: str) -> dict[str, Any]:
        return {"host": host, **self.ASSETS.get(host, {"role": "unknown", "criticality": "medium"})}

    # -- dispatch ----------------------------------------------------------
    def call(self, name: str, **kwargs: Any) -> Any:
        if name not in self.ALLOWED:
            raise PermissionError(f"tool '{name}' is not on the allow-list")
        return getattr(self, name)(**kwargs)

    def as_json(self, name: str, **kwargs: Any) -> str:
        return json.dumps(self.call(name, **kwargs), default=str)[:4000]
