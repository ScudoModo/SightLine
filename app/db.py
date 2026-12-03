"""SQLite persistence for Sightline. WAL mode, additive migrations, indexes."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from typing import Any, Iterator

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
    mac      TEXT,
    raw      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_src ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
CREATE INDEX IF NOT EXISTS idx_events_mac ON events(mac);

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
CREATE INDEX IF NOT EXISTS idx_alerts_entity ON alerts(entity);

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
    duration_ms     REAL NOT NULL DEFAULT 0,
    status          TEXT NOT NULL DEFAULT 'new',
    assignee        TEXT NOT NULL DEFAULT 'unassigned',
    device_id       TEXT,
    updated_at      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_incidents_severity ON incidents(severity);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);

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
CREATE INDEX IF NOT EXISTS idx_trace_ts ON trace(ts);

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL DEFAULT '',
    role          TEXT NOT NULL DEFAULT 'analyst',
    created_at    TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS login_tokens (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email      TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    code_hash  TEXT NOT NULL,
    purpose    TEXT NOT NULL DEFAULT 'login',
    expires_at TEXT NOT NULL,
    used_at    TEXT,
    attempts   INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    ip         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_login_tokens_hash ON login_tokens(token_hash);

CREATE TABLE IF NOT EXISTS sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    csrf       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ip         TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS outbox (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    email      TEXT NOT NULL,
    subject    TEXT NOT NULL,
    body       TEXT NOT NULL,
    link       TEXT NOT NULL DEFAULT '',
    code       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    sent       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
    id           TEXT PRIMARY KEY,
    hostname     TEXT NOT NULL UNIQUE,
    mac          TEXT NOT NULL UNIQUE,
    ip           TEXT NOT NULL DEFAULT '',
    os           TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL DEFAULT 'workstation',
    connectivity TEXT NOT NULL DEFAULT 'on-prem',
    status       TEXT NOT NULL DEFAULT 'online',
    risk         INTEGER NOT NULL DEFAULT 0,
    agent        TEXT NOT NULL DEFAULT '4.2.1',
    owner        TEXT NOT NULL DEFAULT '',
    tags         TEXT NOT NULL DEFAULT '[]',
    notes        TEXT NOT NULL DEFAULT '',
    last_seen    TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);

CREATE TABLE IF NOT EXISTS response_actions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT,
    device_id   TEXT,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'done',
    actor       TEXT NOT NULL DEFAULT 'system',
    note        TEXT NOT NULL DEFAULT '',
    result      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_actions_incident ON response_actions(incident_id);

CREATE TABLE IF NOT EXISTS blocklist (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    indicator   TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'ip',
    reason      TEXT NOT NULL DEFAULT '',
    incident_id TEXT,
    active      INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    UNIQUE(indicator, kind)
);

CREATE TABLE IF NOT EXISTS assistant_messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    role       TEXT NOT NULL,
    content    TEXT NOT NULL,
    tools      TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assistant_user ON assistant_messages(user_id, id);

CREATE TABLE IF NOT EXISTS audit_runs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor      TEXT NOT NULL DEFAULT 'system',
    score      INTEGER NOT NULL,
    grade      TEXT NOT NULL,
    summary    TEXT NOT NULL DEFAULT '',
    findings   TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA cache_size=-32000")
    conn.execute("PRAGMA temp_store=MEMORY")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        _migrate(conn)


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}  # audit: ignore - internal schema name


def _migrate(conn: sqlite3.Connection) -> None:
    """Additive migrations for databases created by older versions."""
    incident_columns = _columns(conn, "incidents")
    additions = {
        "injection_hits": "TEXT NOT NULL DEFAULT '[]'",
        "duration_ms": "REAL NOT NULL DEFAULT 0",
        "status": "TEXT NOT NULL DEFAULT 'new'",
        "assignee": "TEXT NOT NULL DEFAULT 'unassigned'",
        "device_id": "TEXT",
        "updated_at": "TEXT NOT NULL DEFAULT ''",
    }
    for column, ddl in additions.items():
        if column not in incident_columns:
            conn.execute(f"ALTER TABLE incidents ADD COLUMN {column} {ddl}")  # audit: ignore - internal schema name

    event_columns = _columns(conn, "events")
    if "mac" not in event_columns:
        conn.execute("ALTER TABLE events ADD COLUMN mac TEXT")


def get_setting(key: str, default: str = "") -> str:
    try:
        with connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return str(row["value"]) if row else default
    except sqlite3.Error:
        return default


def set_setting(key: str, value: str) -> None:
    init_db()
    with connect() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )


def reset_db(*, include_users: bool = False) -> None:
    init_db()
    tables = [
        "events", "alerts", "incidents", "trace", "devices", "response_actions",
        "blocklist", "assistant_messages", "audit_runs", "outbox", "login_tokens", "sessions",
    ]
    if include_users:
        tables.append("users")
    with connect() as conn:
        for table in tables:
            conn.execute(f"DELETE FROM {table}")  # audit: ignore - internal table name
        conn.execute("DELETE FROM sqlite_sequence")


def json_load(value: str | None, default: Any = None) -> Any:
    try:
        return json.loads(value or "")
    except (TypeError, ValueError):
        return default if default is not None else []
