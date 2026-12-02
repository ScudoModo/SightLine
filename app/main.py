"""FastAPI entrypoint: JSON API, server-rendered dashboard, SSE trace stream."""

from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import platform
import shutil
import sys
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__
from .agents.llm import LLM
from .agents.orchestrator import run_pipeline
from .config import BASE_DIR, DATA_DIR, DB_PATH, EVIDENCE_DIR, FIXTURE_DIR, REPORTS_DIR, RULES_PATH, public_settings
from .db import connect, init_db
from .detect.engine import load_rules
from .ingest import loader
from .seed import main as seed_main
from .trace import TRACE_PATH

WEB = Path(__file__).parent / "web"
STARTED_AT = time.time()

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
BACKENDS = {"auto", "ollama", "openai", "deterministic"}


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="SOC-in-a-Box", version=__version__, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")
templates = Jinja2Templates(directory=str(WEB / "templates"))


# ---------------------------------------------------------------- data
def _incidents() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM incidents").fetchall()
    out = []
    for row in rows:
        item = dict(row)
        for field in ("alerts", "recommendations", "mitre", "injection_hits"):
            item[field] = json.loads(item.get(field) or "[]")
        timeline = json.loads(item["timeline"] or "[]")
        item["timeline"] = timeline.get("timeline", []) if isinstance(timeline, dict) else timeline
        out.append(item)
    return sorted(out, key=lambda i: (SEVERITY_ORDER.get(i["severity"], 9), i["created_at"]))


def _incident(incident_id: str) -> dict[str, Any]:
    for item in _incidents():
        if item["id"] == incident_id:
            return item
    raise HTTPException(status_code=404, detail="incident not found")


def _counts() -> dict[str, Any]:
    with connect() as conn:
        events = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
        alerts = conn.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
        trace = conn.execute("SELECT COUNT(*) c FROM trace").fetchone()["c"]
    incidents = _incidents()
    return {
        "events": events,
        "alerts": alerts,
        "trace": trace,
        "incidents": len(incidents),
        "critical": sum(1 for i in incidents if i["severity"] == "critical"),
        "high": sum(1 for i in incidents if i["severity"] == "high"),
        "medium": sum(1 for i in incidents if i["severity"] == "medium"),
        "low": sum(1 for i in incidents if i["severity"] == "low"),
    }


def _metrics() -> dict[str, Any]:
    incidents = _incidents()
    counts = _counts()
    durations = [i["duration_ms"] for i in incidents if i.get("duration_ms")]
    return {
        **counts,
        "avg_duration_ms": round(sum(durations) / len(durations), 1) if durations else 0,
        "total_duration_ms": round(sum(durations), 1),
        "injection_attempts": sum(len(i.get("injection_hits") or []) for i in incidents),
        "models": sorted({i["model"] for i in incidents if i.get("model")}),
        "uptime_seconds": round(time.time() - STARTED_AT, 1),
        "version": __version__,
    }


def _page_context(request: Request, **extra: Any) -> dict[str, Any]:
    return {
        "request": request,
        "counts": _counts(),
        "settings": public_settings(),
        "version": __version__,
        **extra,
    }


def _health_report() -> dict[str, Any]:
    """Checks a new user can run on their own machine, without secrets."""
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str, critical: bool = True) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail, "critical": critical})

    add("Python", sys.version_info >= (3, 10), platform.python_version())
    add("Platform", True, f"{platform.system()} {platform.release()} ({platform.machine()})", critical=False)

    for label, path in (
        ("Data dir", DATA_DIR),
        ("Reports dir", REPORTS_DIR),
        ("Evidence dir", EVIDENCE_DIR),
    ):
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".write-probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            add(label, True, f"writable · {path}")
        except OSError as exc:
            add(label, False, f"not writable: {exc}")

    try:
        with connect() as conn:
            conn.execute("SELECT COUNT(*) FROM events").fetchone()
        add("SQLite", True, f"{DB_PATH.stat().st_size // 1024} KB · {DB_PATH}")
    except Exception as exc:  # pragma: no cover - defensive
        add("SQLite", False, str(exc))

    try:
        rules = load_rules(RULES_PATH)
        add("Detection rules", len(rules) > 0, f"{len(rules)} loaded from {RULES_PATH.name}")
    except Exception as exc:  # pragma: no cover - defensive
        add("Detection rules", False, str(exc))

    llm = LLM().health()
    add(
        "Model backend",
        True,
        f"{llm['backend']} · {llm['model']}",
        critical=False,
    )
    add(
        "Disk free",
        shutil.disk_usage(BASE_DIR).free > 200 * 1024 * 1024,
        f"{shutil.disk_usage(BASE_DIR).free // (1024 * 1024)} MB free",
        critical=False,
    )

    return {
        "checks": checks,
        "ok": all(c["ok"] for c in checks if c["critical"]),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "trace_file": TRACE_PATH,
        "trace_size": TRACE_PATH.stat().st_size if TRACE_PATH.exists() else 0,
    }


# ---------------------------------------------------------------- pages
@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    incidents = _incidents()
    severity = Counter(i["severity"] for i in incidents)
    return templates.TemplateResponse(
        request,
        "index.html",
        _page_context(
            request,
            incidents=incidents,
            severity=severity,
            metrics=_metrics(),
            rules=load_rules(RULES_PATH),
            llm=LLM().health(),
        ),
    )


@app.get("/incident/{incident_id}", response_class=HTMLResponse)
def incident_page(request: Request, incident_id: str) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "incident.html",
        _page_context(request, incident=_incident(incident_id)),
    )


@app.get("/trace", response_class=HTMLResponse)
def trace_page(request: Request) -> HTMLResponse:
    with connect() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM trace ORDER BY n DESC LIMIT 100").fetchall()]
    rows.reverse()
    return templates.TemplateResponse(
        request, "trace.html", _page_context(request, rows=rows)
    )


@app.get("/health", response_class=HTMLResponse)
def health_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request, "health.html", _page_context(request, health=_health_report(), llm=LLM().health())
    )


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request, "settings.html", _page_context(request, settings=public_settings())
    )


# ---------------------------------------------------------------- api
@app.get("/api/incidents")
def api_incidents(
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low)$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> JSONResponse:
    items = _incidents()
    if severity:
        items = [i for i in items if i["severity"] == severity]
    return JSONResponse({"total": len(items), "items": items[offset : offset + limit]})


@app.get("/api/incidents/{incident_id}")
def api_incident(incident_id: str) -> JSONResponse:
    return JSONResponse(_incident(incident_id))


@app.get("/api/rules")
def api_rules() -> JSONResponse:
    return JSONResponse({"rules": load_rules(RULES_PATH)})


@app.get("/api/export/incidents.csv")
def export_incidents_csv() -> PlainTextResponse:
    items = _incidents()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "severity", "entity", "title", "rules", "confidence", "model", "duration_ms", "created_at"])
    for i in items:
        writer.writerow(
            [
                i["id"],
                i["severity"],
                i["entity"],
                i["title"],
                " ".join(i["alerts"]),
                i["confidence"],
                i["model"],
                i.get("duration_ms", 0),
                i["created_at"],
            ]
        )
    return PlainTextResponse(
        buffer.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="soc-incidents.csv"'},
    )


@app.get("/api/metrics")
def api_metrics() -> JSONResponse:
    return JSONResponse(_metrics())


@app.get("/api/settings")
def api_settings() -> JSONResponse:
    return JSONResponse(public_settings())


@app.get("/api/trace")
def api_trace(since: int = 0, limit: int = 200) -> JSONResponse:
    with connect() as conn:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM trace WHERE n > ? ORDER BY n LIMIT ?", (since, limit)
            ).fetchall()
        ]
    for row in rows:
        row["artifacts"] = json.loads(row["artifacts"] or "[]")
    return JSONResponse(rows)


@app.get("/api/trace/stream")
async def api_trace_stream(since: int = 0) -> StreamingResponse:
    async def generator() -> AsyncIterator[str]:
        cursor = since
        for _ in range(600):
            with connect() as conn:
                rows = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM trace WHERE n > ? ORDER BY n LIMIT 50", (cursor,)
                    ).fetchall()
                ]
            for row in rows:
                cursor = max(cursor, row["n"])
                row["artifacts"] = json.loads(row["artifacts"] or "[]")
                yield f"data: {json.dumps(row)}\n\n"
            if not rows:
                yield ": keepalive\n\n"
            await asyncio.sleep(1.0)

    return StreamingResponse(generator(), media_type="text/event-stream")


@app.post("/api/run")
def api_run(backend: str | None = Query(default=None)) -> JSONResponse:
    if backend and backend not in BACKENDS:
        raise HTTPException(status_code=400, detail=f"unknown backend '{backend}'")

    if not loader.all_events():
        seed_main()
        loader.load_file(FIXTURE_DIR / "events.jsonl", reset=True)

    summary = run_pipeline(llm=LLM(backend) if backend else None)
    return JSONResponse(summary)


@app.post("/api/seed")
def api_seed() -> JSONResponse:
    seed_main()
    count = loader.load_file(FIXTURE_DIR / "events.jsonl", reset=True)
    return JSONResponse({"loaded": count})


@app.get("/api/health")
def api_health() -> JSONResponse:
    return JSONResponse(
        {"status": "ok", "version": __version__, "llm": LLM().health(), "counts": _counts()}
    )


@app.get("/reports/{name}")
def download_report(name: str) -> PlainTextResponse:
    path = REPORTS_DIR / name
    if not path.resolve().is_relative_to(REPORTS_DIR.resolve()) or not path.exists():
        raise HTTPException(status_code=404, detail="report not found")
    return PlainTextResponse(path.read_text(encoding="utf-8"))
