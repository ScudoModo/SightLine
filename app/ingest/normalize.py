"""Normalize parsed records into validated Event models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

from ..models import Event
from ..macaddr import normalize as normalize_mac

REQUIRED = ("ts", "host", "source", "kind")


def normalize(record: dict[str, Any]) -> Event:
    missing = [k for k in REQUIRED if not record.get(k)]
    if missing:
        raise ValueError(f"record missing required fields: {missing}")

    ts = record["ts"]
    if isinstance(ts, str):
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = ts

    cmdline = record.get("cmdline")
    if cmdline is not None:
        cmdline = str(cmdline)[:4000]

    return Event(
        ts=dt,
        host=str(record["host"])[:200],
        source=record["source"],
        kind=str(record["kind"]),
        user=record.get("user"),
        process=record.get("process"),
        parent=record.get("parent"),
        src_ip=record.get("src_ip"),
        dst_ip=record.get("dst_ip"),
        dst_port=record.get("dst_port"),
        path=record.get("path"),
        cmdline=cmdline,
        mac=normalize_mac(record.get("mac")) or None,
        raw=record.get("raw") or {},
    )


def normalize_all(records: Iterable[dict[str, Any]]) -> list[Event]:
    events: list[Event] = []
    for record in records:
        try:
            events.append(normalize(record))
        except ValueError:
            continue  # malformed line: skip rather than poison the batch
    events.sort(key=lambda e: e.ts)
    return events
