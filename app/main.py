"""Sightline web application: console pages, JSON API, SSE and auth."""

from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import math
import platform
import shutil
import sys
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import parse_qs, quote

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import (
    FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse,
    Response, StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from . import __version__, assistant, audit, auth, devices, help as help_docs, markdown, reporting, response
from .agents.llm import LLM, clear_cache as clear_llm_cache, provider_health, test_provider
from .agents.orchestrator import run_pipeline
from .config import (
    AUTH_ENABLED, BASE_DIR, DATA_DIR, DB_PATH, EVIDENCE_DIR, FIXTURE_DIR, HOST, PORT,
    PROVIDERS, REPORTS_DIR, RULES_PATH, save_env, public_settings, update_provider,
    provider_env_names,
)
from .db import connect, get_setting, init_db, json_load, set_setting
from .detect.engine import load_rules
from .dashboard import overview
from .incidents import (
    counts, get_incident, incident_events, list_incidents, metrics, recent_trace,
)
from .ingest import loader
from .seed import main as seed_main
from .trace import TRACE_PATH

WEB = Path(__file__).parent / "web"
STARTED_AT = time.time()
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="Sightline", version=__version__, lifespan=lifespan)
app.add_middleware(GZipMiddleware, minimum_size=600)
app.mount("/static", StaticFiles(directory=WEB / "static"), name="static")
templates = Jinja2Templates(directory=str(WEB / "templates"))


def _ago(value: str | None) -> str:
    if not value:
        return "—"
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)[:16]
    seconds = (datetime.now(timezone.utc) - moment).total_seconds()
    if seconds < 0:
        return "just now"
    if seconds < 60:
        return f"{int(seconds)}s ago"
    if seconds < 3600:
        return f"{int(seconds // 60)}m ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)}h ago"
    return f"{int(seconds // 86400)}d ago"


def _shortdt(value: str | None) -> str:
    if not value:
        return "—"
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%d %b · %H:%M")
    except ValueError:
        return str(value)[:16]


templates.env.filters["ago"] = _ago
templates.env.filters["shortdt"] = _shortdt
templates.env.filters["md"] = lambda text: Markup(markdown.to_html(text))
templates.env.globals["APP_NAME"] = "Sightline"
templates.env.globals["TAGLINE"] = "See the attack before it spreads."


# ---------------------------------------------------------------- middleware
@app.middleware("http")
async def gate(request: Request, call_next):
    path = request.url.path
    if path.startswith("/static/") or path in {"/favicon.ico", "/favicon.svg"}:
        result = await call_next(request)
        result.headers["Cache-Control"] = "public, max-age=86400"
        return result

    user = auth.load_user(request)
    if auth.AUTH_ENABLED and not user and not auth.public_path(path):
        if path.startswith("/api/"):
            return JSONResponse({"detail": "authentication required"}, status_code=401)
        return auth.login_redirect(path)
    if auth.AUTH_ENABLED and user and path == "/login":
        return RedirectResponse("/", status_code=303)

    result = await call_next(request)
    result.headers.setdefault("X-Content-Type-Options", "nosniff")
    result.headers.setdefault("X-Frame-Options", "DENY")
    result.headers.setdefault("Referrer-Policy", "no-referrer")
    result.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    result.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    result.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'",
    )
    result.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
    if not path.startswith("/api/"):
        result.headers.setdefault("Cache-Control", "no-store")
    return result


def csrf(request: Request) -> None:
    auth.csrf_guard(request)


async def _json(request: Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="invalid JSON body") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="JSON object required")
    return data


async def _form(request: Request) -> dict[str, str]:
    body = (await request.body()).decode("utf-8", "replace")
    return {key: values[0] for key, values in parse_qs(body).items()}


# ---------------------------------------------------------------- context
def ctx(request: Request, **extra: Any) -> dict[str, Any]:
    user = getattr(request.state, "user", None)
    session = getattr(request.state, "session", {}) or {}
    return {
        "request": request,
        "user": user,
        "csrf_token": session.get("csrf", "dev"),
        "counts": counts(),
        "settings": public_settings(),
        "health": provider_health(),
        "version": __version__,
        "path": request.url.path,
        "auth_enabled": AUTH_ENABLED,
        "uptime": round(time.time() - STARTED_AT),
        **extra,
    }


def _health_report() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: str, critical: bool = True) -> None:
        checks.append({"name": name, "ok": ok, "detail": detail, "critical": critical})

    add("Python", sys.version_info >= (3, 10), platform.python_version())
    add("Platform", True, f"{platform.system()} {platform.release()} ({platform.machine()})", False)
    for label, path in (("Data directory", DATA_DIR), ("Reports", REPORTS_DIR), ("Evidence", EVIDENCE_DIR)):
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".write-probe"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            add(label, True, f"writable · {path}", False)
        except OSError as exc:
            add(label, False, f"not writable: {exc}")
    try:
        with connect() as conn:
            conn.execute("SELECT COUNT(*) FROM events").fetchone()
        add("SQLite", True, f"{DB_PATH.stat().st_size // 1024} KB · WAL")
    except Exception as exc:
        add("SQLite", False, str(exc))
    try:
        rules = load_rules(RULES_PATH)
        add("Detection rules", bool(rules), f"{len(rules)} loaded")
    except Exception as exc:
        add("Detection rules", False, str(exc))
    health = provider_health()
    add("Model router", True, f"{health['provider']} · {health['model']}", False)
    add("Authentication", True, "enabled" if AUTH_ENABLED else "disabled (demo mode)", False)
    add("Disk free", shutil.disk_usage(BASE_DIR).free > 200 * 1024 * 1024,
        f"{shutil.disk_usage(BASE_DIR).free // (1024 * 1024)} MB free", False)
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
    return templates.TemplateResponse(
        request,
        "index.html",
        ctx(
            request,
            data=overview(),
            rules=load_rules(RULES_PATH),
            device_stats=devices.stats(),
            response_stats=response.response_stats(),
            metrics=metrics(),
        ),
    )


@app.get("/incidents", response_class=HTMLResponse)
def incidents_page(
    request: Request,
    q: str = "",
    severity: str = "",
    status: str = "",
    page: int = Query(default=1, ge=1),
) -> HTMLResponse:
    all_items = list_incidents(q=q, severity=severity, status=status)
    per_page = 12
    pages = max(1, math.ceil(len(all_items) / per_page))
    page = min(page, pages)
    items = all_items[(page - 1) * per_page : page * per_page]
    return templates.TemplateResponse(
        request,
        "incidents.html",
        ctx(request, incidents=items, total=len(all_items), page=page, pages=pages,
            q=q, severity=severity, status=status),
    )


@app.get("/incident/{incident_id}", response_class=HTMLResponse)
def incident_page(request: Request, incident_id: str) -> HTMLResponse:
    incident = get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="incident not found")
    device = devices.get_device(incident["device_id"]) if incident.get("device_id") else devices.device_by_entity(incident["entity"])
    return templates.TemplateResponse(
        request,
        "incident.html",
        ctx(
            request,
            incident=incident,
            device=device,
            attack_path=response.build_attack_path(incident),
            iocs=response.iocs(incident),
            actions=response.list_actions(incident_id),
            events=incident_events(incident),
            playbooks=response.PLAYBOOKS,
            related=[item for item in devices.device_incidents(device) if item["id"] != incident_id][:5] if device else [],
        ),
    )


@app.get("/devices", response_class=HTMLResponse)
def devices_page(request: Request, q: str = "", status: str = "", connectivity: str = "", kind: str = "") -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "devices.html",
        ctx(request, devices=devices.list_devices(q=q, status=status, connectivity=connectivity, kind=kind),
            stats=devices.stats(), q=q, status=status, connectivity=connectivity, kind=kind),
    )


@app.get("/devices/{device_id}", response_class=HTMLResponse)
def device_page(request: Request, device_id: str) -> HTMLResponse:
    device = devices.get_device(device_id)
    if not device:
        raise HTTPException(status_code=404, detail="device not found")
    return templates.TemplateResponse(
        request,
        "device.html",
        ctx(request, device=device, incidents=devices.device_incidents(device),
            events=devices.device_events(device), stats=devices.stats()),
    )


@app.get("/response", response_class=HTMLResponse)
def response_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "response.html",
        ctx(request, actions=response.list_actions(limit=60), blocklist=response.blocklist(),
            stats=response.response_stats(), playbooks=response.PLAYBOOKS,
            incidents=list_incidents(status="new") + list_incidents(status="investigating")),
    )


@app.get("/assistant", response_class=HTMLResponse)
def assistant_page(request: Request) -> HTMLResponse:
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    return templates.TemplateResponse(
        request,
        "assistant.html",
        ctx(request, messages=assistant.history(user.get("id") or 0), suggestions=assistant.SUGGESTIONS,
            topics=help_docs.TOPICS[:6]),
    )


@app.get("/reports", response_class=HTMLResponse)
def reports_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "reports.html",
        ctx(request, generated=reporting.list_reports(), incidents=list_incidents()),
    )


@app.get("/security", response_class=HTMLResponse)
def security_page(request: Request) -> HTMLResponse:
    latest = audit.latest()
    return templates.TemplateResponse(
        request,
        "security.html",
        ctx(request, latest=latest, audit_files=(REPORTS_DIR / "security-audit.md").exists()),
    )


@app.get("/trace", response_class=HTMLResponse)
def trace_page(request: Request) -> HTMLResponse:
    with connect() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM trace ORDER BY n DESC LIMIT 200").fetchall()]
    rows.reverse()
    for row in rows:
        row["artifacts"] = json_load(row.get("artifacts"), [])
    return templates.TemplateResponse(request, "trace.html", ctx(request, rows=rows))


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request) -> HTMLResponse:
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    return templates.TemplateResponse(
        request,
        "settings.html",
        ctx(request, health=provider_health(), users=auth.list_users() if user.get("role") == "admin" else [],
            env_path=str(BASE_DIR / ".env")),
    )


@app.get("/health", response_class=HTMLResponse)
def health_page(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request, "health.html", ctx(request, report=_health_report()))


@app.get("/help", response_class=HTMLResponse)
def help_page(request: Request, q: str = "") -> HTMLResponse:
    return templates.TemplateResponse(
        request, "help.html", ctx(request, topics=help_docs.search(q), q=q, topic=None)
    )


@app.get("/help/{slug}", response_class=HTMLResponse)
def help_topic(request: Request, slug: str) -> HTMLResponse:
    topic = help_docs.find(slug)
    if not topic:
        raise HTTPException(status_code=404, detail="help topic not found")
    return templates.TemplateResponse(
        request, "help.html", ctx(request, topics=help_docs.TOPICS, q="", topic=topic)
    )


# ---------------------------------------------------------------- auth pages
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = "/") -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "login.html",
        {"request": request, "error": "", "next": auth.safe_next(next), "settings": public_settings(),
         "version": __version__, "dev_mailbox": auth.DEV_MAILBOX},
    )


@app.post("/auth/request")
async def auth_request(request: Request):
    form = await _form(request)
    email = form.get("email", "")
    next_url = auth.safe_next(form.get("next", "/"))
    try:
        result = auth.request_login(email, request)
    except auth.AuthError as exc:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"request": request, "error": str(exc), "next": next_url, "settings": public_settings(),
             "version": __version__, "dev_mailbox": auth.DEV_MAILBOX},
            status_code=400,
        )
    return RedirectResponse(
        f"/login/sent?email={quote(result['email'])}&next={quote(next_url)}", status_code=303
    )


@app.get("/login/sent", response_class=HTMLResponse)
def login_sent(request: Request, email: str = "", next: str = "/") -> HTMLResponse:
    messages = auth.latest_outbox(email) if email else []
    return templates.TemplateResponse(
        request,
        "login_sent.html",
        {"request": request, "email": email, "next": auth.safe_next(next), "message": messages[0] if messages else None,
         "settings": public_settings(), "version": __version__, "dev_mailbox": auth.DEV_MAILBOX},
    )


@app.post("/auth/otp")
async def auth_otp(request: Request):
    form = await _form(request)
    email = form.get("email", "")
    next_url = auth.safe_next(form.get("next", "/"))
    try:
        user = auth.verify_otp(email, form.get("code", ""))
    except auth.AuthError as exc:
        return templates.TemplateResponse(
            request,
            "login_sent.html",
            {"request": request, "email": email, "next": next_url, "message": None, "error": str(exc),
             "settings": public_settings(), "version": __version__, "dev_mailbox": auth.DEV_MAILBOX},
            status_code=400,
        )
    token = auth.create_session(int(user["id"]), request)
    redirect = RedirectResponse(next_url, status_code=303)
    auth.set_session_cookie(redirect, token)
    return redirect


@app.get("/auth/verify")
def auth_verify(request: Request, token: str = "", next: str = "/"):
    try:
        user = auth.verify_magic_token(token)
    except auth.AuthError as exc:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"request": request, "error": str(exc), "next": auth.safe_next(next), "settings": public_settings(),
             "version": __version__, "dev_mailbox": auth.DEV_MAILBOX},
            status_code=400,
        )
    session = auth.create_session(int(user["id"]), request)
    redirect = RedirectResponse(auth.safe_next(next), status_code=303)
    auth.set_session_cookie(redirect, session)
    return redirect


@app.post("/auth/logout")
async def auth_logout(request: Request):
    form = await _form(request)
    session = getattr(request.state, "session", {}) or {}
    if AUTH_ENABLED and form.get("_csrf") != session.get("csrf"):
        raise HTTPException(status_code=403, detail="invalid CSRF token")
    auth.destroy_session(request)
    redirect = RedirectResponse("/login", status_code=303)
    auth.clear_session_cookie(redirect)
    return redirect


@app.get("/dev/inbox", response_class=HTMLResponse)
def dev_inbox(request: Request) -> HTMLResponse:
    if not auth.DEV_MAILBOX:
        raise HTTPException(status_code=404, detail="dev mailbox is disabled")
    host = request.client.host if request.client else ""
    allowed = host in {"127.0.0.1", "::1", "localhost", "testclient"}
    if not allowed and auth.DEV_MAILBOX_PRIVATE:
        try:
            allowed = ipaddress.ip_address(host).is_private
        except ValueError:
            allowed = False
    if not allowed:
        raise HTTPException(status_code=404, detail="dev mailbox is local-only")
    return templates.TemplateResponse(
        request,
        "inbox.html",
        {"request": request, "messages": auth.latest_outbox(), "settings": public_settings(), "version": __version__},
    )


# ---------------------------------------------------------------- report downloads
@app.get("/incident/{incident_id}/report.html")
def report_html(incident_id: str, download: int = 0):
    if not get_incident(incident_id):
        raise HTTPException(status_code=404, detail="incident not found")
    paths = reporting.write_bundle(incident_id)
    return FileResponse(
        paths["html"], media_type="text/html", filename=f"sightline-{incident_id}.html",
        content_disposition_type="attachment" if download else "inline",
    )


@app.get("/incident/{incident_id}/report.md")
def report_markdown(incident_id: str):
    if not get_incident(incident_id):
        raise HTTPException(status_code=404, detail="incident not found")
    reporting.write_bundle(incident_id)
    return FileResponse(
        REPORTS_DIR / incident_id / "report.md", media_type="text/markdown",
        filename=f"sightline-{incident_id}.md", content_disposition_type="attachment",
    )


@app.get("/incident/{incident_id}/report.json")
def report_json(incident_id: str):
    if not get_incident(incident_id):
        raise HTTPException(status_code=404, detail="incident not found")
    reporting.write_bundle(incident_id)
    return FileResponse(
        REPORTS_DIR / incident_id / "report.json", media_type="application/json",
        filename=f"sightline-{incident_id}.json", content_disposition_type="attachment",
    )


@app.get("/reports/{name:path}")
def report_file(name: str):
    path = (REPORTS_DIR / name).resolve()
    if not path.is_relative_to(REPORTS_DIR.resolve()) or not path.is_file():
        raise HTTPException(status_code=404, detail="report not found")
    return FileResponse(path, filename=path.name, content_disposition_type="attachment")


# ---------------------------------------------------------------- API
@app.get("/api/health")
def api_health() -> JSONResponse:
    return JSONResponse(
        {"status": "ok", "version": __version__, "llm": provider_health(), "counts": counts(),
         "devices": devices.stats(), "auth_enabled": AUTH_ENABLED}
    )


@app.get("/api/metrics")
def api_metrics() -> JSONResponse:
    return JSONResponse({**metrics(), "uptime_seconds": round(time.time() - STARTED_AT, 1)})


@app.get("/api/settings")
def api_settings() -> JSONResponse:
    return JSONResponse({**public_settings(), "health": provider_health()})


@app.get("/api/rules")
def api_rules() -> JSONResponse:
    return JSONResponse({"rules": load_rules(RULES_PATH)})


@app.get("/api/incidents")
def api_incidents(
    q: str = "",
    severity: str | None = Query(default=None, pattern="^(critical|high|medium|low)$"),
    status: str = "",
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> JSONResponse:
    items = list_incidents(q=q, severity=severity or "", status=status)
    return JSONResponse({"total": len(items), "items": items[offset : offset + limit]})


@app.get("/api/incidents/{incident_id}")
def api_incident(incident_id: str) -> JSONResponse:
    incident = get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="incident not found")
    return JSONResponse(
        {**incident, "attack_path": response.build_attack_path(incident), "iocs": response.iocs(incident),
         "response_actions": response.list_actions(incident_id)}
    )


@app.get("/api/export/incidents.csv")
def export_incidents_csv() -> PlainTextResponse:
    items = list_incidents()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "severity", "status", "entity", "device", "title", "rules", "confidence", "model", "created_at"])
    for item in items:
        writer.writerow([
            item["id"], item["severity"], item.get("status", ""), item["entity"],
            item.get("device_hostname", ""), item["title"], " ".join(item["alerts"]),
            item["confidence"], item["model"], item["created_at"],
        ])
    return PlainTextResponse(
        buffer.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sightline-incidents.csv"'},
    )


@app.get("/api/export/devices.csv")
def export_devices_csv() -> PlainTextResponse:
    items = devices.list_devices()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "hostname", "mac", "ip", "os", "kind", "connectivity", "status", "risk", "owner", "vendor", "vlan"])
    for item in items:
        writer.writerow([
            item["id"], item["hostname"], item["mac"], item["ip"], item["os"], item["kind"],
            item["connectivity"], item["status"], item["risk"], item["owner"], item["vendor"], item["route"]["vlan"],
        ])
    return PlainTextResponse(
        buffer.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="sightline-devices.csv"'},
    )


@app.get("/api/trace")
def api_trace(since: int = 0, limit: int = 200) -> JSONResponse:
    with connect() as conn:
        rows = [
            dict(r) for r in conn.execute(
                "SELECT * FROM trace WHERE n > ? ORDER BY n LIMIT ?", (since, limit)
            ).fetchall()
        ]
    for row in rows:
        row["artifacts"] = json_load(row.get("artifacts"), [])
    return JSONResponse(rows)


@app.get("/api/trace/stream")
async def api_trace_stream(since: int = 0) -> StreamingResponse:
    async def generator() -> AsyncIterator[str]:
        cursor = since
        for _ in range(600):
            with connect() as conn:
                rows = [
                    dict(r) for r in conn.execute(
                        "SELECT * FROM trace WHERE n > ? ORDER BY n LIMIT 50", (cursor,)
                    ).fetchall()
                ]
            for row in rows:
                cursor = max(cursor, row["n"])
                row["artifacts"] = json_load(row.get("artifacts"), [])
                yield f"data: {json.dumps(row)}\n\n"
            if not rows:
                yield ": keepalive\n\n"
            await asyncio.sleep(1.0)

    return StreamingResponse(generator(), media_type="text/event-stream")


@app.post("/api/run", dependencies=[Depends(csrf)])
def api_run(backend: str | None = Query(default=None)) -> JSONResponse:
    allowed = set(PROVIDERS) | {"auto", "deterministic"}
    if backend and backend not in allowed:
        raise HTTPException(status_code=400, detail=f"unknown backend '{backend}'")
    if not loader.all_events():
        seed_main()
        loader.load_file(FIXTURE_DIR / "events.jsonl", reset=True)
    summary = run_pipeline(llm=LLM(backend) if backend else None)
    clear_llm_cache()
    return JSONResponse(summary)


@app.post("/api/seed", dependencies=[Depends(csrf)])
def api_seed() -> JSONResponse:
    seed_main()
    count = loader.load_file(FIXTURE_DIR / "events.jsonl", reset=True)
    return JSONResponse({"loaded": count, "devices": devices.stats()["total"]})


@app.get("/api/devices")
def api_devices(q: str = "", status: str = "", connectivity: str = "", kind: str = "") -> JSONResponse:
    items = devices.list_devices(q=q, status=status, connectivity=connectivity, kind=kind)
    return JSONResponse({"total": len(items), "items": items, "stats": devices.stats()})


@app.post("/api/devices", dependencies=[Depends(csrf)], status_code=201)
async def api_create_device(request: Request) -> JSONResponse:
    data = await _json(request)
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    try:
        device = devices.create_device(data, actor=user.get("name") or "analyst")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(device, status_code=201)


@app.get("/api/devices/{device_id}")
def api_device(device_id: str) -> JSONResponse:
    device = devices.get_device(device_id)
    if not device:
        raise HTTPException(status_code=404, detail="device not found")
    return JSONResponse({**device, "incidents": devices.device_incidents(device)})


@app.patch("/api/devices/{device_id}", dependencies=[Depends(csrf)])
async def api_update_device(device_id: str, request: Request) -> JSONResponse:
    data = await _json(request)
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    try:
        device = devices.update_device(device_id, data, actor=user.get("name") or "analyst")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="device not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(device)


@app.delete("/api/devices/{device_id}", dependencies=[Depends(csrf)])
def api_delete_device(device_id: str, request: Request) -> JSONResponse:
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    if not devices.delete_device(device_id, actor=user.get("name") or "analyst"):
        raise HTTPException(status_code=404, detail="device not found")
    return JSONResponse({"deleted": device_id})


@app.post("/api/devices/{device_id}/isolate", dependencies=[Depends(csrf)])
async def api_isolate(device_id: str, request: Request) -> JSONResponse:
    data = await _json(request)
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    try:
        device = devices.set_isolation(device_id, bool(data.get("isolated", True)), user.get("name") or "analyst")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="device not found") from exc
    return JSONResponse(device)


@app.get("/api/incidents/{incident_id}/actions")
def api_actions(incident_id: str) -> JSONResponse:
    if not get_incident(incident_id):
        raise HTTPException(status_code=404, detail="incident not found")
    return JSONResponse({"items": response.list_actions(incident_id)})


@app.post("/api/incidents/{incident_id}/actions", dependencies=[Depends(csrf)])
async def api_execute_action(incident_id: str, request: Request) -> JSONResponse:
    data = await _json(request)
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    try:
        result = response.execute_action(
            incident_id, str(data.get("action", "")), target=str(data.get("target", "")),
            actor=user.get("name") or user.get("email") or "analyst", note=str(data.get("note", "")),
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="incident not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


@app.get("/api/blocklist")
def api_blocklist() -> JSONResponse:
    return JSONResponse({"items": response.blocklist()})


@app.post("/api/blocklist", dependencies=[Depends(csrf)], status_code=201)
async def api_block(request: Request) -> JSONResponse:
    data = await _json(request)
    indicator = str(data.get("indicator", "")).strip()
    if not indicator:
        raise HTTPException(status_code=400, detail="indicator is required")
    kind = str(data.get("kind", "ip"))
    if kind not in {"ip", "domain", "hash", "url"}:
        raise HTTPException(status_code=400, detail="invalid indicator kind")
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    with connect() as conn:
        conn.execute(
            """INSERT INTO blocklist (indicator, kind, reason, incident_id, active, created_at)
               VALUES (?,?,?,?,1,?)
               ON CONFLICT(indicator, kind) DO UPDATE SET active=1, reason=excluded.reason""",
            (indicator, kind, str(data.get("reason", "manual block")), data.get("incident_id"),
             datetime.now(timezone.utc).isoformat()),
        )
    return JSONResponse({"indicator": indicator, "kind": kind, "active": True}, status_code=201)


@app.delete("/api/blocklist/{entry_id}", dependencies=[Depends(csrf)])
def api_unblock(entry_id: int, request: Request) -> JSONResponse:
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    if not response.unblock(entry_id, user.get("name") or "analyst"):
        raise HTTPException(status_code=404, detail="blocklist entry not found")
    return JSONResponse({"removed": entry_id})


@app.post("/api/assistant", dependencies=[Depends(csrf)])
async def api_assistant(request: Request) -> JSONResponse:
    data = await _json(request)
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    try:
        result = assistant.answer(str(data.get("message", "")), user)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse({**result, "html": markdown.to_html(result["reply"])})


@app.get("/api/assistant/history")
def api_assistant_history(request: Request) -> JSONResponse:
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    return JSONResponse({"items": assistant.history(user.get("id") or 0)})


@app.delete("/api/assistant/history", dependencies=[Depends(csrf)])
def api_assistant_clear(request: Request) -> JSONResponse:
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    assistant.clear(user.get("id") or 0)
    return JSONResponse({"cleared": True})


@app.get("/api/search")
def api_search(q: str = "") -> JSONResponse:
    return JSONResponse(
        {
            "incidents": list_incidents(q=q, limit=6),
            "devices": devices.list_devices(q=q, limit=6),
            "help": help_docs.search(q)[:5],
        }
    )


@app.get("/api/security/audit")
def api_audit_latest() -> JSONResponse:
    latest = audit.latest()
    return JSONResponse(latest or {"score": None, "findings": []})


@app.post("/api/security/audit", dependencies=[Depends(csrf)])
def api_audit_run(request: Request) -> JSONResponse:
    if AUTH_ENABLED:
        auth.require_admin(request)
    user = getattr(request.state, "user", None) or auth.DEMO_USER
    return JSONResponse(audit.run_audit(actor=user.get("name") or "audit"))


@app.get("/api/providers")
def api_providers() -> JSONResponse:
    return JSONResponse(provider_health(force=True))


@app.post("/api/providers/test", dependencies=[Depends(csrf)])
async def api_provider_test(request: Request) -> JSONResponse:
    data = await _json(request)
    try:
        return JSONResponse(test_provider(str(data.get("provider", ""))))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"connection failed: {exc}") from exc


@app.post("/api/providers/select", dependencies=[Depends(csrf)])
async def api_provider_select(request: Request) -> JSONResponse:
    if AUTH_ENABLED:
        auth.require_admin(request)
    data = await _json(request)
    provider = str(data.get("provider", "auto"))
    if provider not in set(PROVIDERS) | {"auto", "deterministic"}:
        raise HTTPException(status_code=400, detail="unknown provider")
    set_setting("llm.provider", provider)
    if provider in PROVIDERS:
        update_provider(provider, base=str(data.get("base") or "") or None, model=str(data.get("model") or "") or None)
        key = str(data.get("api_key") or "").strip()
        env_names = PROVIDERS[provider].get("key_env") or ()
        base_env, model_env = provider_env_names(provider)
        updates: dict[str, str] = {}
        if key and env_names:
            updates[env_names[0]] = key
        if data.get("base"):
            updates[base_env] = str(data["base"]).strip()
        if data.get("model"):
            updates[model_env] = str(data["model"]).strip()
        if updates:
            save_env(updates)
    clear_llm_cache()
    return JSONResponse({"provider": provider, "health": provider_health(force=True)})


@app.get("/favicon.ico")
@app.get("/favicon.svg")
def favicon():
    return FileResponse(WEB / "static" / "favicon.svg", media_type="image/svg+xml")


@app.exception_handler(404)
async def not_found(request: Request, exc: HTTPException):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "not found"}, status_code=404)
    return templates.TemplateResponse(
        request, "error.html", ctx(request, code=404, message="That page is not in the workspace."),
        status_code=404,
    )
