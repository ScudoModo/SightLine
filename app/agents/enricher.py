"""Stage 2: deterministic enrichment (asset, process chain, evidence)."""

from __future__ import annotations

import json
from typing import Any

from ..db import connect
from ..models import Alert


def _events_for(alert_ids: list[int]) -> list[dict[str, Any]]:
    if not alert_ids:
        return []
    placeholders = ",".join("?" for _ in alert_ids)
    with connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY ts", alert_ids
        ).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["raw"] = json.loads(item.get("raw") or "{}")
        out.append(item)
    return out


def _process_chain(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    for event in events:
        if not event.get("process"):
            continue
        key = (event["host"], event["process"], event.get("parent"))
        if key in seen:
            continue
        seen.add(key)
        chain.append(
            {
                "host": event["host"],
                "process": event["process"],
                "parent": event.get("parent"),
                "cmdline": event.get("cmdline"),
                "ts": event["ts"],
            }
        )
    return chain[:12]


def enrich(group: dict, toolbox_cls) -> dict[str, Any]:
    alerts: list[Alert] = group["alerts"]
    event_ids = sorted({eid for a in alerts for eid in a.event_ids})
    events = _events_for(event_ids)
    toolbox = toolbox_cls(events)

    return {
        "incident_id": group["id"],
        "entity": group["entity"],
        "severity_hint": group["severity"],
        "first_seen": group["first_seen"].isoformat(),
        "last_seen": group["last_seen"].isoformat(),
        "rule_ids": group["rule_ids"],
        "alerts": [
            {
                "rule_id": a.rule_id,
                "title": a.title,
                "severity": a.severity,
                "ts": a.ts.isoformat(),
                "confidence": a.confidence,
                "event_ids": a.event_ids,
            }
            for a in alerts
        ],
        "event_count": len(events),
        "events": [
            {
                "id": e["id"],
                "ts": e["ts"],
                "host": e["host"],
                "kind": e["kind"],
                "user": e["user"],
                "process": e["process"],
                "parent": e["parent"],
                "src_ip": e["src_ip"],
                "dst_port": e["dst_port"],
                "path": e["path"],
                "cmdline": e["cmdline"],
            }
            for e in events[:25]
        ],
        "process_chain": _process_chain(events),
        "asset": toolbox.get_asset(group["entity"]),
        "toolbox": toolbox,
    }
