"""Stage 1: deterministic correlation of alerts into incidents.

Grouping is by entity and then by time gap, so two separate intrusions from the
same host do not become one incident. No model is involved here on purpose:
grouping must be reproducible.
"""

from __future__ import annotations

import hashlib
from datetime import datetime

from ..config import CORRELATION_WINDOW_SECONDS
from ..models import Alert


def incident_id(entity: str, first_seen: datetime) -> str:
    digest = hashlib.sha1(f"{entity}:{first_seen.date().isoformat()}".encode()).hexdigest()[:6].upper()
    return f"INC-{first_seen.strftime('%Y%m%d')}-{digest}"


def correlate(alerts: list[Alert], window_seconds: int = CORRELATION_WINDOW_SECONDS) -> list[dict]:
    by_entity: dict[str, list[Alert]] = {}
    for alert in sorted(alerts, key=lambda a: a.ts):
        by_entity.setdefault(alert.entity, []).append(alert)

    groups: list[dict] = []
    for entity, items in by_entity.items():
        current: list[Alert] = [items[0]]
        for alert in items[1:]:
            if (alert.ts - current[-1].ts).total_seconds() <= window_seconds:
                current.append(alert)
            else:
                groups.append(_group(entity, current))
                current = [alert]
        groups.append(_group(entity, current))

    return sorted(groups, key=lambda g: g["first_seen"])


def _group(entity: str, alerts: list[Alert]) -> dict:
    severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    top = max(alerts, key=lambda a: severity_rank.get(a.severity, 0))
    return {
        "id": incident_id(entity, alerts[0].ts),
        "entity": entity,
        "alerts": alerts,
        "rule_ids": sorted({a.rule_id for a in alerts}),
        "severity": top.severity,
        "first_seen": alerts[0].ts,
        "last_seen": alerts[-1].ts,
        "confidence": round(max(a.confidence for a in alerts), 2) if len(alerts) == 1 else 0.9,
    }
