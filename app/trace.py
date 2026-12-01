"""Append-only evidence log. Both the app's agents and the dev agents write here.

CLI:
    python -m app.trace log --actor builder-backend --phase build --task T16 \
        --action "implement correlator" --tool edit --target app/agents/correlator.py \
        --artifact tests/test_agents_contract.py::test_grouping
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from .config import EVIDENCE_DIR
from .db import connect, init_db
from .models import TraceRecord

TRACE_PATH = EVIDENCE_DIR / "trace.jsonl"


def _next_n() -> int:
    init_db()
    with connect() as conn:
        row = conn.execute("SELECT COALESCE(MAX(n), 0) + 1 AS n FROM trace").fetchone()
        return int(row["n"])


def log(
    actor: str,
    phase: str,
    task: str,
    action: str,
    tool: str,
    target: str = "",
    result: str = "ok",
    artifacts: list[str] | None = None,
    committed: str = "",
    payload: str = "",
) -> TraceRecord:
    n = _next_n()
    rec = TraceRecord(
        n=n,
        ts=datetime.now(timezone.utc),
        actor=actor,
        phase=phase,
        task=task,
        action=action,
        tool=tool,
        target=target,
        input_sha256=hashlib.sha256(payload.encode()).hexdigest()[:16] if payload else "",
        result=result,  # type: ignore[arg-type]
        artifacts=artifacts or [],
        committed=committed,
    )

    with connect() as conn:
        conn.execute(
            """INSERT INTO trace (n, ts, actor, phase, task, action, tool, target,
                                  input_sha256, result, artifacts, committed)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                rec.n, rec.ts.isoformat(), rec.actor, rec.phase, rec.task, rec.action,
                rec.tool, rec.target, rec.input_sha256, rec.result,
                json.dumps(rec.artifacts), rec.committed,
            ),
        )

    TRACE_PATH.parent.mkdir(parents=True, exist_ok=True)
    with TRACE_PATH.open("a", encoding="utf-8") as fh:
        fh.write(rec.model_dump_json() + "\n")
    return rec


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.trace")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("log", help="append one evidence record")
    p.add_argument("--actor", required=True)
    p.add_argument("--phase", required=True)
    p.add_argument("--task", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--tool", default="shell")
    p.add_argument("--target", default="")
    p.add_argument("--result", default="ok", choices=["ok", "fail", "skip"])
    p.add_argument("--artifact", action="append", default=[])
    p.add_argument("--committed", default="")
    p.add_argument("--payload", default="")
    args = parser.parse_args(argv)

    rec = log(
        actor=args.actor, phase=args.phase, task=args.task, action=args.action,
        tool=args.tool, target=args.target, result=args.result,
        artifacts=args.artifact, committed=args.committed, payload=args.payload,
    )
    print(f"trace #{rec.n} {rec.actor}/{rec.task} {rec.result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
