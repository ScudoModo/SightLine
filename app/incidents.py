"""Read models shared by pages, APIs, reports and the assistant."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from .db import connect, init_db, json_load

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITIES = ("critical", "high", "medium", "low")
STATUSES = ("new", "investigating", "contained", "eradicated", "resolved", "false_positive")


def _decode(row: Any) -> dict[str, Any]:
    item = dict(row)
    for field in ("alerts", "recommendations", "mitre", "injection_hits"):
        item[field] = json_load(item.get(field), [])
    timeline = json_load(item.get("timeline"), [])
    item["timeline"] = timeline.get("timeline", []) if isinstance(timeline, dict) else timeline
    item.setdefault("status", "new")
    item.setdefault("assignee", "unassigned")
    item.setdefault("device_id", None)
    return item


def list_incidents(
    q: str = "",
    severity: str = "",
    status: str = "",
    limit: int | None = None,
    offset: int = 0,
) -> list[dict[str, Any]]:
    init_db()
    clauses, params = [], []
    if q:
        clauses.append("(i.id LIKE ? OR i.title LIKE ? OR i.entity LIKE ? OR i.narrative LIKE ? OR i.alerts LIKE ?)")
        params.extend([f"%{q}%"] * 5)
    if severity:
        clauses.append("i.severity = ?")
        params.append(severity)
    if status:
        clauses.append("i.status = ?")
        params.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = (
        "SELECT i.*, d.hostname AS device_hostname, d.mac AS device_mac, d.status AS device_status, "
        "d.connectivity AS device_connectivity FROM incidents i "
        "LEFT JOIN devices d ON d.id = i.device_id "
        f"{where} "
        "ORDER BY CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
        "i.created_at DESC"
    )
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params.extend([limit, offset])
    with connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_decode(row) for row in rows]


def get_incident(incident_id: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute(
            "SELECT i.*, d.hostname AS device_hostname, d.mac AS device_mac, d.status AS device_status, "
            "d.connectivity AS device_connectivity FROM incidents i "
            "LEFT JOIN devices d ON d.id = i.device_id WHERE i.id = ?",
            (incident_id,),
        ).fetchone()
    return _decode(row) if row else None


def incident_events(incident: dict[str, Any]) -> list[dict[str, Any]]:
    ids = [entry.get("event_id") for entry in incident.get("timeline", []) if entry.get("event_id")]
    if not ids:
        return []
    placeholders = ",".join("?" for _ in ids)
    with connect() as conn:
        rows = conn.execute(
            f"SELECT * FROM events WHERE id IN ({placeholders}) ORDER BY ts", ids
        ).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["raw"] = json_load(item.get("raw"), {})
        out.append(item)
    return out


def counts() -> dict[str, Any]:
    init_db()
    with connect() as conn:
        row = conn.execute(
            """SELECT
                 (SELECT COUNT(*) FROM events) events,
                 (SELECT COUNT(*) FROM alerts) alerts,
                 (SELECT COUNT(*) FROM incidents) incidents,
                 (SELECT COUNT(*) FROM trace) trace,
                 (SELECT COUNT(*) FROM devices) devices,
                 (SELECT COUNT(*) FROM devices WHERE status='isolated') isolated,
                 (SELECT COUNT(*) FROM response_actions) actions,
                 (SELECT COUNT(*) FROM incidents WHERE severity='critical') critical,
                 (SELECT COUNT(*) FROM incidents WHERE severity='high') high,
                 (SELECT COUNT(*) FROM incidents WHERE severity='medium') medium,
                 (SELECT COUNT(*) FROM incidents WHERE severity='low') low,
                 (SELECT COUNT(*) FROM incidents WHERE status IN ('new','investigating')) open,
                 (SELECT COUNT(*) FROM blocklist WHERE active=1) blocked
            """
        ).fetchone()
    return dict(row)


def metrics() -> dict[str, Any]:
    from .agents.llm import provider_health

    items = list_incidents()
    durations = [i["duration_ms"] for i in items if i.get("duration_ms")]
    health = provider_health()
    return {
        **counts(),
        "avg_duration_ms": round(sum(durations) / len(durations), 1) if durations else 0,
        "total_duration_ms": round(sum(durations), 1),
        "injection_attempts": sum(len(i.get("injection_hits") or []) for i in items),
        "models": sorted({i["model"] for i in items if i.get("model")}),
        "uptime_seconds": 0,
        "version": __import__("app").__version__,
        "llm": health,
    }


def _activity_buckets() -> list[dict[str, Any]]:
    """Events per five minutes across the two hours around the latest event.

    Anchoring on the newest event keeps the demo fixture readable instead of
    pinning every event to a single hour at the end of a wall-clock day.
    """
    now = datetime.now(timezone.utc)
    with connect() as conn:
        latest = conn.execute("SELECT MAX(ts) AS ts FROM events").fetchone()["ts"]
        anchor = now
        if latest:
            try:
                anchor = datetime.fromisoformat(str(latest).replace("Z", "+00:00"))
            except ValueError:
                anchor = now
        end = (anchor + timedelta(minutes=5)).replace(second=0, microsecond=0)
        end -= timedelta(minutes=end.minute % 5)
        start = end - timedelta(minutes=5 * 24)
        rows = conn.execute(
            "SELECT substr(ts, 1, 16) bucket, COUNT(*) c FROM events "
            "WHERE ts >= ? AND ts < ? GROUP BY bucket",
            (start.isoformat(), end.isoformat()),
        ).fetchall()
    found: Counter[str] = Counter()
    for row in rows:
        try:
            moment = datetime.fromisoformat(str(row["bucket"]))
        except ValueError:
            continue
        key = moment.replace(minute=moment.minute - moment.minute % 5).strftime("%Y-%m-%dT%H:%M")
        found[key] += row["c"]
    buckets = []
    for index in range(24):
        moment = start + timedelta(minutes=5 * index)
        buckets.append(
            {
                "label": moment.strftime("%H:%M"),
                "count": found.get(moment.strftime("%Y-%m-%dT%H:%M"), 0),
            }
        )
    return buckets


def _trend() -> list[dict[str, Any]]:
    today = datetime.now(timezone.utc).date()
    with connect() as conn:
        rows = conn.execute("SELECT substr(created_at,1,10) day, COUNT(*) c FROM incidents GROUP BY day").fetchall()
    found = {row["day"]: row["c"] for row in rows}
    out = []
    for offset in range(6, -1, -1):
        day = today - timedelta(days=offset)
        out.append({"label": day.strftime("%a"), "count": found.get(day.isoformat(), 0)})
    return out


def _tactics(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counter: Counter[str] = Counter()
    for incident in items:
        for hit in incident.get("mitre") or []:
            counter[str(hit.get("tactic") or "Unknown")] += 1
    return [{"name": name, "count": count} for name, count in counter.most_common(6)]


def _top_rules(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counter: Counter[str] = Counter()
    for incident in items:
        for rule in incident.get("alerts") or []:
            counter[rule] += 1
    return [{"id": name, "count": count} for name, count in counter.most_common(6)]


def recent_trace(limit: int = 10) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM trace ORDER BY n DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for row in rows:
        item = dict(row)
        item["artifacts"] = json_load(item.get("artifacts"), [])
        out.append(item)
    return out


def dashboard() -> dict[str, Any]:
    items = list_incidents()
    severity = Counter(i["severity"] for i in items)
    status = Counter(i.get("status", "new") for i in items)
    total = len(items)
    threat = min(
        100,
        severity.get("critical", 0) * 22
        + severity.get("high", 0) * 12
        + severity.get("medium", 0) * 4
        + severity.get("low", 0),
    )
    level = "Critical" if threat >= 70 else "High" if threat >= 40 else "Elevated" if threat >= 15 else "Low"
    return {
        "incidents": items,
        "recent": items[:6],
        "severity": severity,
        "status": status,
        "total": total,
        "threat": threat,
        "level": level,
        "events_by_hour": _activity_buckets(),
        "trend": _trend(),
        "tactics": _tactics(items),
        "top_rules": _top_rules(items),
        "trace": recent_trace(8),
        "open": sum(1 for i in items if i.get("status") in {"new", "investigating"}),
    }
