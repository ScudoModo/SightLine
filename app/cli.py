"""Single entrypoint for Sightline operations.

    python -m app.cli doctor               # check this machine before a demo
    python -m app.cli seed                 # generate fixtures and load them into SQLite
    python -m app.cli run --backend ollama # detect + triage, writes reports
    python -m app.cli serve --port 8000    # start the console
    python -m app.cli audit                # run the six code-security agents
    python -m app.cli providers            # show model routing and health
    python -m app.cli eval                 # score against the labeled answer key
"""

from __future__ import annotations

import argparse
import importlib
import json
import platform
import shutil
import socket
import sys

from .config import DATA_DIR, DB_PATH, EVIDENCE_DIR, FIXTURE_DIR, HOST, PORT, PROVIDERS, REPORTS_DIR, RULES_PATH
from .db import init_db, reset_db
from .ingest import loader
from .seed import main as seed_main


def cmd_seed(args: argparse.Namespace) -> int:
    init_db()
    seed_main()
    count = loader.load_file(FIXTURE_DIR / "events.jsonl", reset=True)
    print(f"loaded {count} events into {DB_PATH}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .agents.llm import LLM
    from .agents.orchestrator import run_pipeline

    llm = LLM(args.backend) if args.backend else None
    summary = run_pipeline(llm=llm)

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(f"backend : {summary['model']} ({summary['backend']})")
    print(f"events  : {summary['events']}   alerts: {summary['alerts']}   incidents: {len(summary['incidents'])}")
    for incident in summary["incidents"]:
        print(f"  {incident['id']}  {incident['severity']:<8}  {incident['entity']:<16}  {', '.join(incident['rules'])}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=args.log_level,
    )
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    from .eval import main as eval_main

    return eval_main()


def cmd_reset(args: argparse.Namespace) -> int:
    reset_db()
    print("database cleared")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    from .audit import run_audit

    report = run_audit(actor="cli")
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    print(f"Sightline security audit · {report['score']}/100 (grade {report['grade']})")
    print(report["summary"])
    for agent in report["agents"]:
        print(f"  {agent['name']:<14} {agent['total']:>2} finding(s) · {agent['high']} high/critical")
    for finding in report["findings"][:12]:
        location = f" · {finding['file']}" if finding.get("file") else ""
        print(f"  [{finding['severity']:<8}] {finding['title']}{location}")
    print(f"\nReports: {REPORTS_DIR / 'security-audit.md'} and .json")
    return 0


def cmd_providers(args: argparse.Namespace) -> int:
    from .agents.llm import provider_health, test_provider

    if args.test:
        try:
            result = test_provider(args.test)
        except Exception as exc:
            print(f"{args.test}: {exc}")
            return 1
        print(json.dumps(result, indent=2) if args.json else f"{args.test}: ready · {result['model']} · {result['latency_ms']} ms")
        return 0

    health = provider_health(force=True)
    if args.json:
        print(json.dumps(health, indent=2))
        return 0
    print(f"active  : {health['provider']} ({health['model']})")
    print(f"fallback: {health['chain'] and ', '.join(p['name'] for p in health['chain'])}")
    print(f"note    : {health['note']}\n")
    for item in health["providers"]:
        state = "ready" if item["reachable"] else ("configured" if item["configured"] else "no key")
        print(f"  {item['name']:<12} {state:<10} {item['model']}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Environment checks for a fresh clone on any OS."""
    checks: list[tuple[str, bool, str, bool]] = []

    def add(name: str, ok: bool, detail: str, critical: bool = True) -> None:
        checks.append((name, ok, detail, critical))

    add("Python", sys.version_info >= (3, 10), platform.python_version())
    add("Platform", True, f"{platform.system()} {platform.release()} ({platform.machine()})", False)

    for module in ("fastapi", "uvicorn", "jinja2", "pydantic", "yaml", "httpx"):
        try:
            importlib.import_module(module)
            add(f"import {module}", True, "installed")
        except ImportError:
            add(f"import {module}", False, "missing — run pip install -r requirements.txt")

    for label, path in (("data", DATA_DIR), ("reports", REPORTS_DIR), ("evidence", EVIDENCE_DIR)):
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".doctor-probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            add(f"{label} dir", True, str(path))
        except OSError as exc:
            add(f"{label} dir", False, f"{path}: {exc}")

    try:
        from .detect.engine import load_rules

        count = len(load_rules(RULES_PATH))
        add("detection rules", count > 0, f"{count} rules | {RULES_PATH.name}")
    except Exception as exc:  # pragma: no cover - defensive
        add("detection rules", False, str(exc))

    try:
        init_db()
        with __import__("sqlite3").connect(DB_PATH) as conn:
            conn.execute("SELECT COUNT(*) FROM events").fetchone()
        add("SQLite", True, str(DB_PATH))
    except Exception as exc:  # pragma: no cover - defensive
        add("SQLite", False, str(exc))

    from .agents.llm import LLM, ollama_available

    llm = LLM()
    add(
        "model backend",
        llm.backend != "deterministic" or args.allow_fallback,
        f"{llm.backend} | {llm.model_name}"
        + ("" if ollama_available() else " (deterministic fallback works; run ollama serve for LLM triage)"),
        False,
    )

    try:
        with socket.socket() as sock:
            sock.bind((HOST, args.port))
        add("port", True, f"{HOST}:{args.port} free")
    except OSError:
        add("port", True, f"{HOST}:{args.port} already in use (probably the dashboard)", False)

    free_mb = shutil.disk_usage(DATA_DIR).free // (1024 * 1024)
    add("disk", free_mb > 200, f"{free_mb} MB free", False)

    if args.json:
        print(json.dumps([{"check": c[0], "ok": c[1], "detail": c[2]} for c in checks], indent=2))
    else:
        print(f"Sightline doctor | {platform.platform()}\n")
        for name, ok, detail, critical in checks:
            mark = "ok  " if ok else ("FAIL" if critical else "warn")
            print(f"  [{mark}] {name:<22} {detail}")
        failed = [c for c in checks if c[3] and not c[1]]
        print()
        if failed:
            print(f"{len(failed)} critical check(s) failed.")
        else:
            print("All critical checks passed. Next: python -m app.cli seed && python -m app.cli run")

    return 0 if all(c[1] for c in checks if c[3]) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sightline", description="Sightline — XDR detection, triage and response")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("seed", help="generate and load the attack fixture").set_defaults(func=cmd_seed)
    sub.add_parser("eval", help="score against the answer key").set_defaults(func=cmd_eval)
    sub.add_parser("reset", help="clear the database").set_defaults(func=cmd_reset)

    audit = sub.add_parser("audit", help="run the six code-security review agents")
    audit.add_argument("--json", action="store_true", help="print the full report as JSON")
    audit.set_defaults(func=cmd_audit)

    providers = sub.add_parser("providers", help="show model routing and provider health")
    providers.add_argument("--test", metavar="NAME", help="send a connectivity check to one provider")
    providers.add_argument("--json", action="store_true", help="machine-readable output")
    providers.set_defaults(func=cmd_providers)

    doctor = sub.add_parser("doctor", help="check this machine before a demo")
    doctor.add_argument("--port", type=int, default=PORT)
    doctor.add_argument("--json", action="store_true")
    doctor.add_argument("--allow-fallback", action="store_true", help="treat a missing model as ok")
    doctor.set_defaults(func=cmd_doctor, allow_fallback=False)

    run = sub.add_parser("run", help="run detection and triage")
    run.add_argument("--backend", choices=["auto", "deterministic", *PROVIDERS], default=None,
                     help="override the configured model backend for this run")
    run.add_argument("--json", action="store_true", help="print the full JSON summary")
    run.set_defaults(func=cmd_run)

    serve = sub.add_parser("serve", help="start the console")
    serve.add_argument("--host", default=HOST)
    serve.add_argument("--port", type=int, default=PORT)
    serve.add_argument("--reload", action="store_true", help="reload on code changes (development)")
    serve.add_argument("--log-level", default="info", choices=["critical", "error", "warning", "info", "debug"])
    serve.set_defaults(func=cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
