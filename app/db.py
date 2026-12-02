"""SQLite persistence. WAL mode, idempotent schema creation."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from typing import Iterator

from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts       TEXT NOT NULL,
    host     TEXT NOT NULL,
    source   TEXT NOT NULL,
    kind     TEXT NOT NULL,
    user     TEXT,
    process  TEXT,
    parent   TEXT,
    src_ip   TEXT,
    dst_ip   TEXT,
    dst_port INTEGER,
    path     TEXT,
    cmdline  TEXT,
    raw      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);

CREATE TABLE IF NOT EXISTS alerts (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id   TEXT NOT NULL,
    title     TEXT NOT NULL,
    severity  TEXT NOT NULL,
    entity    TEXT NOT NULL,
    ts        TEXT NOT NULL,
    event_ids TEXT NOT NULL,
    confidence REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id              TEXT PRIMARY KEY,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    entity          TEXT NOT NULL,
    alerts          TEXT NOT NULL,
    timeline        TEXT NOT NULL,
    mitre           TEXT NOT NULL,
    narrative       TEXT NOT NULL,
    recommendations TEXT NOT NULL,
    confidence      REAL NOT NULL,
    model           TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    injection_hits  TEXT NOT NULL DEFAULT '[]',
    duration_ms     REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS trace (
    n            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    actor        TEXT NOT NULL,
    phase        TEXT NOT NULL,
    task         TEXT NOT NULL,
    action       TEXT NOT NULL,
    tool         TEXT NOT NULL,
    target       TEXT NOT NULL DEFAULT '',
    input_sha256 TEXT NOT NULL DEFAULT '',
    result       TEXT NOT NULL DEFAULT 'ok',
    artifacts    TEXT NOT NULL DEFAULT '[]',
    committed    TEXT NOT NULL DEFAULT ''
);
"""


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Additive migrations for databases created by older versions."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(incidents)")}
    if "injection_hits" not in columns:
        conn.execute("ALTER TABLE incidents ADD COLUMN injection_hits TEXT NOT NULL DEFAULT '[]'")
    if "duration_ms" not in columns:
        conn.execute("ALTER TABLE incidents ADD COLUMN duration_ms REAL NOT NULL DEFAULT 0")


def reset_db() -> None:
    with connect() as conn:
        for table in ("events", "alerts", "incidents", "trace"):
            conn.execute(f"DELETE FROM {table}")
        conn.execute("DELETE FROM sqlite_sequence")
