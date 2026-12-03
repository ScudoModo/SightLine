"""Dashboard aggregates and compact SVG chart geometry.

The overview intentionally mirrors the density of the supplied EPP dashboard:
six KPI tiles followed by nine small cards on a six-column grid. Every value
comes from the local database; nothing on the page is decorative mock data.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from math import ceil, floor, log10, pi
from typing import Any, Iterable

from . import devices as device_store
from .db import connect
from .incidents import _top_rules, counts, list_incidents, recent_trace

# CrowdStrike-adjacent chart palette used by the reference dashboard.
COLORS = {
    "critical": "#e8453c",
    "high": "#ee7b45",
    "medium": "#fbc72e",
    "low": "#8fe6a0",
    "info": "#4cd0f0",
    "cyan": "#5bd0f0",
    "blue": "#8a9cf5",
    "lime": "#cdeec0",
    "violet": "#6b6bf0",
    "purple": "#b06ae8",
    "pink": "#e88ab0",
    "muted": "#aaa",
}

SEVERITIES = ("critical", "high", "medium", "low")


# ---------------------------------------------------------------- time helpers
def _parse(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _floor_five(moment: datetime) -> datetime:
    return moment.replace(minute=moment.minute - moment.minute % 5, second=0, microsecond=0)


def _window() -> tuple[datetime, datetime, list[str]]:
    """Two hours of five-minute buckets anchored on the newest event."""
    with connect() as conn:
        latest = conn.execute("SELECT MAX(ts) AS ts FROM events").fetchone()["ts"]
    anchor = _parse(latest) or datetime.now(timezone.utc)
    end = _floor_five(anchor + timedelta(minutes=5))
    start = end - timedelta(minutes=5 * 24)
    labels = [(start + timedelta(minutes=5 * index)).strftime("%H:%M") for index in range(24)]
    return start, end, labels


def _buckets(rows: Iterable[Any], start: datetime, value_key: str = "ts") -> Counter[str]:
    found: Counter[str] = Counter()
    for row in rows:
        moment = _parse(row[value_key])
        if not moment:
            continue
        found[_floor_five(moment).strftime("%Y-%m-%dT%H:%M")] += 1
    return found


def _bucket_labels(start: datetime) -> tuple[list[str], list[str]]:
    keys, labels = [], []
    for index in range(24):
        moment = start + timedelta(minutes=5 * index)
        keys.append(moment.strftime("%Y-%m-%dT%H:%M"))
        labels.append(moment.strftime("%H:%M"))
    return keys, labels


# ---------------------------------------------------------------- chart geometry
def _scale(max_value: int, lines: int = 5) -> tuple[int, int]:
    if max_value <= 0:
        return 10, 2
    raw = max_value / lines
    magnitude = 10 ** floor(log10(raw)) if raw > 0 else 1
    step = magnitude
    for multiplier in (1, 2, 2.5, 5, 10):
        candidate = magnitude * multiplier
        if candidate >= raw:
            step = candidate
            break
    step = max(1, int(round(step)))
    return int(ceil(max_value / step) * step), step


def _label_indices(total: int, wanted: int = 6) -> list[int]:
    if total <= wanted:
        return list(range(total))
    return sorted({round(index * (total - 1) / (wanted - 1)) for index in range(wanted)})


def line_chart(
    series: list[dict[str, Any]],
    labels: list[str],
    width: int = 330,
    height: int = 150,
) -> dict[str, Any]:
    values = [value for item in series for value in item["values"]]
    ymax, step = _scale(max(values or [0]))
    left, top, right, bottom = 26, 6, 6, height - 14
    span = max(1, len(labels) - 1)
    x = lambda index: left + (width - right - left) * index / span
    y = lambda value: bottom - (bottom - top) * value / ymax
    grid = []
    value = 0
    while value <= ymax:
        grid.append({"value": value, "y": round(y(value), 2)})
        value += step
    xlabels = [
        {"x": round(x(index), 2), "label": labels[index]}
        for index in _label_indices(len(labels))
    ]
    return {
        "width": width,
        "height": height,
        "left": left,
        "right": right,
        "top": top,
        "bottom": bottom,
        "ymax": ymax,
        "grid": grid,
        "xlabels": xlabels,
        "series": [
            {
                "label": item["label"],
                "color": item["color"],
                "points": " ".join(
                    f"{round(x(index), 2)},{round(y(value), 2)}"
                    for index, value in enumerate(item["values"])
                ),
                "dots": [
                    {"x": round(x(index), 2), "y": round(y(value), 2)}
                    for index, value in enumerate(item["values"])
                ],
            }
            for item in series
        ],
    }


def stacked_chart(
    groups: list[dict[str, Any]],
    width: int = 330,
    height: int = 150,
    rotate: bool = False,
) -> dict[str, Any]:
    totals = [sum(group["segments"].values()) for group in groups]
    ymax, step = _scale(max(totals or [0]))
    left, top, right = 32, 6, 6
    bottom = height - (44 if rotate else 14)
    grid = []
    value = 0
    while value <= ymax:
        grid.append({"value": value, "y": round(bottom - (bottom - top) * value / ymax, 2)})
        value += step
    slot = (width - right - left) / max(1, len(groups))
    bar_width = min(22, max(6, slot * 0.58))
    bars = []
    for index, group in enumerate(groups):
        x = left + slot * index + (slot - bar_width) / 2
        cursor = 0.0
        segments = []
        for severity in SEVERITIES:
            amount = int(group["segments"].get(severity, 0))
            if amount <= 0:
                continue
            segment_height = (bottom - top) * amount / ymax
            segments.append(
                {
                    "color": COLORS[severity],
                    "y": round(bottom - cursor - segment_height, 2),
                    "height": round(segment_height, 2),
                }
            )
            cursor += segment_height
        bars.append({"x": round(x, 2), "width": round(bar_width, 2), "segments": segments})
    xlabels = []
    for index, group in enumerate(groups):
        center = left + slot * index + slot / 2
        xlabels.append(
            {
                "x": round(center, 2),
                "y": height - (40 if rotate else 4),
                "label": group["label"],
                "rotate": rotate,
            }
        )
    return {
        "width": width,
        "height": height,
        "left": left,
        "right": right,
        "top": top,
        "bottom": bottom,
        "ymax": ymax,
        "grid": grid,
        "bars": bars,
        "xlabels": xlabels,
    }


def donut(
    segments: list[dict[str, Any]],
    size: int = 180,
    radius: int = 54,
    stroke: int = 15,
    center: str = "0",
    font_size: int = 24,
) -> dict[str, Any]:
    total = sum(max(0, int(item["value"])) for item in segments) or 1
    circumference = 2 * pi * radius
    offset = 0.0
    out = []
    for item in segments:
        fraction = max(0, int(item["value"])) / total
        out.append(
            {
                "label": item["label"],
                "value": item["value"],
                "color": item["color"],
                "dash": round(fraction * circumference, 3),
                "offset": round(-offset * circumference, 3),
                "gap": round(circumference, 3),
            }
        )
        offset += fraction
    return {
        "size": size,
        "radius": radius,
        "stroke": stroke,
        "center": center,
        "font_size": font_size,
        "segments": out,
        "circumference": round(circumference, 3),
    }


# ---------------------------------------------------------------- data slices
def _os_family(name: str) -> str:
    value = (name or "").lower()
    if "windows" in value:
        return "Windows"
    if "macos" in value or "mac os" in value or "darwin" in value:
        return "macOS"
    if "ubuntu" in value or "debian" in value or "linux" in value:
        return "Linux"
    if "cisco" in value or "ios-xe" in value or "network" in value:
        return "Network"
    return "Other"


def _os_mix(device_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counter: Counter[str] = Counter(_os_family(item.get("os", "")) for item in device_rows)
    order = [
        ("Windows", COLORS["cyan"]),
        ("Linux", COLORS["violet"]),
        ("macOS", COLORS["pink"]),
        ("Network", COLORS["medium"]),
        ("Other", COLORS["muted"]),
    ]
    return [{"label": label, "value": counter.get(label, 0), "color": color} for label, color in order]


def _alert_severity() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT severity, COUNT(*) c FROM alerts GROUP BY severity"
        ).fetchall()
    found = Counter({str(row["severity"]): int(row["c"]) for row in rows})
    return [
        {"label": level.title(), "value": found.get(level, 0), "color": COLORS[level]}
        for level in SEVERITIES
    ]


def _risk_mix(device_rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counter = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0})
    for item in device_rows:
        risk = int(item.get("risk") or 0)
        if risk >= 80:
            counter["critical"] += 1
        elif risk >= 60:
            counter["high"] += 1
        elif risk >= 35:
            counter["medium"] += 1
        else:
            counter["low"] += 1
    return [{"label": level.title(), "value": counter[level], "color": COLORS[level]} for level in SEVERITIES]


def _activity(start: datetime) -> tuple[list[str], list[dict[str, Any]]]:
    keys, labels = _bucket_labels(start)
    end = (start + timedelta(minutes=120)).isoformat()
    with connect() as conn:
        events = conn.execute(
            "SELECT ts, host FROM events WHERE ts >= ? AND ts < ?", (keys[0], end)
        ).fetchall()
        alerts = conn.execute(
            "SELECT ts FROM alerts WHERE ts >= ? AND ts < ?", (keys[0], end)
        ).fetchall()
    event_counts: Counter[str] = Counter()
    host_sets: dict[str, set[str]] = defaultdict(set)
    for row in events:
        moment = _parse(row["ts"])
        if not moment:
            continue
        key = _floor_five(moment).strftime("%Y-%m-%dT%H:%M")
        event_counts[key] += 1
        if row["host"]:
            host_sets[key].add(str(row["host"]))
    alert_counts = _buckets(alerts, start)
    series = [
        {
            "label": "Events",
            "color": COLORS["cyan"],
            "values": [event_counts.get(key, 0) for key in keys],
        },
        {
            "label": "Alerts",
            "color": COLORS["critical"],
            "values": [alert_counts.get(key, 0) for key in keys],
        },
        {
            "label": "Hosts",
            "color": COLORS["violet"],
            "values": [len(host_sets.get(key, set())) for key in keys],
        },
    ]
    return labels, series


def _sources(start: datetime) -> tuple[list[str], list[dict[str, Any]]]:
    keys, labels = _bucket_labels(start)
    end = (start + timedelta(minutes=120)).isoformat()
    with connect() as conn:
        rows = conn.execute(
            "SELECT ts, source FROM events WHERE ts >= ? AND ts < ?", (keys[0], end)
        ).fetchall()
    found: dict[str, Counter[str]] = defaultdict(Counter)
    for row in rows:
        moment = _parse(row["ts"])
        if not moment:
            continue
        key = _floor_five(moment).strftime("%Y-%m-%dT%H:%M")
        found[str(row["source"])][key] += 1
    mapping = [
        ("sysmon", "Windows", COLORS["cyan"]),
        ("auditd", "Linux", COLORS["violet"]),
        ("cowrie", "Honeypot", COLORS["medium"]),
    ]
    series = [
        {
            "label": label,
            "color": color,
            "values": [found[source].get(key, 0) for key in keys],
        }
        for source, label, color in mapping
    ]
    return labels, series


def _tactic_chart(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    tactics: dict[str, Counter[str]] = defaultdict(Counter)
    for incident in items:
        for hit in incident.get("mitre") or []:
            name = str(hit.get("tactic") or "Unknown")
            tactics[name][str(incident.get("severity") or "low")] += 1
    ordered = sorted(tactics.items(), key=lambda pair: sum(pair[1].values()), reverse=True)[:6]
    return [{"label": name, "segments": dict(counter)} for name, counter in ordered]


def _rule_chart() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT rule_id, severity, COUNT(*) c FROM alerts GROUP BY rule_id, severity ORDER BY rule_id"
        ).fetchall()
    grouped: dict[str, Counter[str]] = defaultdict(Counter)
    for row in rows:
        grouped[str(row["rule_id"])][str(row["severity"])] += int(row["c"])
    return [{"label": rule, "segments": dict(counter)} for rule, counter in grouped.items()]


def _top_detections(limit: int = 4) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT title, COUNT(*) c FROM alerts GROUP BY title ORDER BY c DESC, title LIMIT ?",
            (limit,),
        ).fetchall()
    return [{"title": row["title"], "count": int(row["c"])} for row in rows]


def _tactic_for(incident: dict[str, Any]) -> str:
    hits = incident.get("mitre") or []
    if not hits:
        return "Unmapped"
    return str(hits[0].get("tactic") or hits[0].get("technique") or "Unmapped")


# ---------------------------------------------------------------- overview
def overview() -> dict[str, Any]:
    items = list_incidents()
    severity = Counter(str(item.get("severity") or "low") for item in items)
    status = Counter(str(item.get("status") or "new") for item in items)
    total = len(items)
    threat = min(
        100,
        severity.get("critical", 0) * 22
        + severity.get("high", 0) * 12
        + severity.get("medium", 0) * 4
        + severity.get("low", 0),
    )
    level = "Critical" if threat >= 70 else "High" if threat >= 40 else "Elevated" if threat >= 15 else "Low"
    device_rows = device_store.list_devices(limit=500)
    start, _end, _labels = _window()
    activity_labels, activity_series = _activity(start)
    source_labels, source_series = _sources(start)
    os_mix = _os_mix(device_rows)
    risk_mix = _risk_mix(device_rows)
    severity_mix = _alert_severity()
    top_detections = _top_detections()
    alert_total = int(counts().get("alerts") or 0)
    resolved = sum(status.get(name, 0) for name in ("contained", "eradicated", "resolved"))
    recent = []
    for incident in items[:2]:
        recent.append({**incident, "tactic": _tactic_for(incident)})
    return {
        "incidents": items,
        "recent": recent,
        "severity": severity,
        "status": status,
        "total": total,
        "open": sum(status.get(name, 0) for name in ("new", "investigating")),
        "resolved": resolved,
        "threat": threat,
        "level": level,
        "counts": counts(),
        "activity": line_chart(activity_series, activity_labels),
        "sources": line_chart(source_series, source_labels),
        "severity_donut": donut(
            severity_mix, center=str(sum(item["value"] for item in severity_mix)), font_size=24
        ),
        "risk_donut": donut(risk_mix, center=str(len(device_rows)), font_size=24),
        "tactic_chart": stacked_chart(_tactic_chart(items), rotate=True),
        "rule_chart": stacked_chart(_rule_chart()),
        "os_mix": os_mix,
        "os_donut": donut(os_mix, center=f"{len(device_rows):,}", font_size=24),
        "risk_mix": risk_mix,
        "severity_mix": severity_mix,
        "top_rules": _top_rules(items),
        "top_detections": top_detections,
        "alert_total": alert_total,
        "trace": recent_trace(8),
    }
