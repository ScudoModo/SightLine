"""FastAPI entrypoint: JSON API, server-rendered dashboard, SSE trace stream."""

from __future__ import annotations

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .agents.llm import LLM
from .agents.orchestrator import run_pipeline
from .config import BASE_DIR, REPORTS_DIR
from .db import connect, init_db
from .ingest import loader
from .seed import main as seed_main

WEB = Path(__file__).parent / "web"
@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="SOC-in-a-Box", version="0.1.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")
templates = Jinja2Templates(directory=str(WEB / "templates"))

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ---------------------------------------------------------------- helpers
def _incidents() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM incidents").fetchall()
    out = []
    for row in rows:
        item = dict(row)
        for field in ("alerts", "recommendations", "mitre"):
            item[field] = json.loads(item[field] or "[]")
        raw_timeline = json.loads(item["timeline"] or "{}")
        item["timeline"] = raw_timeline.get("timeline", []) if isinstance(raw_timeline, dict) else raw_timeline
        out.append(item)
    return sorted(out, key=lambda i: (SEVERITY_ORDER.get(i["severity"], 9), i["created_at"]), reverse=False)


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
    }


# ---------------------------------------------------------------- pages
@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "index.html",
        {"incidents": _incidents(), "counts": _counts(), "llm": LLM().health()},
    )


@app.get("/incident/{incident_id}", response_class=HTMLResponse)
def incident_page(request: Request, incident_id: str) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "incident.html",
        {"incident": _incident(incident_id), "counts": _counts()},
    )


@app.get("/trace", response_class=HTMLResponse)
def trace_page(request: Request) -> HTMLResponse:
    with connect() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM trace ORDER BY n DESC LIMIT 50").fetchall()]
    rows.reverse()
    return templates.TemplateResponse(
        request, "trace.html", {"rows": rows, "counts": _counts()}
    )


# ---------------------------------------------------------------- api
@app.get("/api/incidents")
def api_incidents() -> JSONResponse:
    return JSONResponse(_incidents())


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
        for _ in range(600):  # ~10 minutes, then the client reconnects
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
def api_run() -> JSONResponse:
    events = loader.all_events()
    if not events:
        seed_main()
        loader.load_file(BASE_DIR / "data" / "fixtures" / "events.jsonl", reset=True)
    summary = run_pipeline()
    return JSONResponse(summary)


@app.post("/api/seed")
def api_seed() -> JSONResponse:
    seed_main()
    count = loader.load_file(BASE_DIR / "data" / "fixtures" / "events.jsonl", reset=True)
    return JSONResponse({"loaded": count})


@app.get("/api/health")
def api_health() -> JSONResponse:
    return JSONResponse({"status": "ok", "llm": LLM().health(), "counts": _counts()})


@app.get("/reports/{name}")
def download_report(name: str):
    path = REPORTS_DIR / name
    if not path.exists():
        raise HTTPException(status_code=404, detail="report not found")
    from fastapi.responses import PlainTextResponse

    return PlainTextResponse(path.read_text(encoding="utf-8"))
