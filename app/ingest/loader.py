"""Load normalized events into SQLite."""

from __future__ import annotations

import json
from pathlib import Path

from ..db import connect, init_db
from ..models import Event
from .normalize import normalize_all
from .parsers import parse_evtx, parse_file


def load_file(path: Path | str, *, reset: bool = False) -> int:
    path = Path(path)
    if path.suffix.lower() == ".evtx":
        records = parse_evtx(path)
    else:
        records = parse_file(path)
    return load_records(records, reset=reset)


def load_records(records: list[dict], *, reset: bool = False) -> int:
    events = normalize_all(records)
    init_db()
    with connect() as conn:
        if reset:
            conn.execute("DELETE FROM events")
            conn.execute("DELETE FROM sqlite_sequence WHERE name='events'")
        conn.executemany(
            """INSERT INTO events (ts, host, source, kind, user, process, parent,
                                   src_ip, dst_ip, dst_port, path, cmdline, mac, raw)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            [
                (
                    e.ts.isoformat(), e.host, e.source, e.kind, e.user, e.process,
                    e.parent, e.src_ip, e.dst_ip, e.dst_port, e.path, e.cmdline,
                    e.mac, json.dumps(e.raw),
                )
                for e in events
            ],
        )
    return len(events)


def all_events() -> list[Event]:
    init_db()
    with connect() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY ts, id").fetchall()
    return [_row_to_event(r) for r in rows]


def _row_to_event(row) -> Event:
    return Event(
        id=row["id"],
        ts=row["ts"],
        host=row["host"],
        source=row["source"],
        kind=row["kind"],
        user=row["user"],
        process=row["process"],
        parent=row["parent"],
        src_ip=row["src_ip"],
        dst_ip=row["dst_ip"],
        dst_port=row["dst_port"],
        path=row["path"],
        cmdline=row["cmdline"],
        mac=row["mac"] if "mac" in row.keys() else None,
        raw=json.loads(row["raw"] or "{}"),
    )
