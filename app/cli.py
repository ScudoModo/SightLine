"""Single entrypoint for the operational commands.

    python -m app.cli seed     # generate fixtures and load them into SQLite
    python -m app.cli run      # detect + triage, writes reports
    python -m app.cli serve    # start the dashboard
    python -m app.cli eval     # score against the labeled answer key
"""

from __future__ import annotations

import argparse
import json
import sys

from .config import BASE_DIR, FIXTURE_DIR
from .db import init_db, reset_db
from .ingest import loader
from .seed import main as seed_main


def cmd_seed(args: argparse.Namespace) -> int:
    init_db()
    seed_main()
    count = loader.load_file(FIXTURE_DIR / "events.jsonl", reset=True)
    print(f"loaded {count} events")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .agents.orchestrator import run_pipeline

    summary = run_pipeline()
    print(json.dumps(summary, indent=2))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("app.main:app", host=args.host, port=args.port, log_level="info")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from .eval import main as eval_main

    return eval_main()


def cmd_reset(args: argparse.Namespace) -> int:
    reset_db()
    print("database cleared")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc-in-a-box")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("seed", help="generate and load the attack fixture").set_defaults(func=cmd_seed)
    sub.add_parser("run", help="run detection and triage").set_defaults(func=cmd_run)
    sub.add_parser("eval", help="score against the answer key").set_defaults(func=cmd_eval)
    sub.add_parser("reset", help="clear the database").set_defaults(func=cmd_reset)

    serve = sub.add_parser("serve", help="start the dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
