"""Passwordless authentication: magic link + one-time code, server sessions.

No passwords are stored. A new email creates an account on first sign-in (the
first account becomes admin). Tokens and OTPs are stored only as HMAC hashes,
expire quickly, are single-use and are rate limited.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from typing import Any

from fastapi import HTTPException, Request, Response
from fastapi.responses import RedirectResponse

from .config import (
    ALLOW_SIGNUP, AUTH_ENABLED, COOKIE_NAME, COOKIE_SECURE, DEV_MAILBOX, DEV_MAILBOX_PRIVATE, LOGIN_RATE_MAX,
    LOGIN_RATE_WINDOW, OTP_MAX_ATTEMPTS, OTP_TTL, PUBLIC_URL, SECRET_KEY, SESSION_TTL,
    SMTP_FROM, SMTP_HOST, SMTP_PASSWORD, SMTP_PORT, SMTP_TLS, SMTP_USER,
)
from .db import connect, init_db
from .trace import log as trace_log

EMAIL_RE = re.compile(r"^[^@\s]{1,120}@[^@\s]+\.[^@\s]{2,}$")
PUBLIC_PREFIXES = (
    "/login", "/auth/", "/static/", "/favicon", "/health", "/api/health",
    "/dev/inbox", "/docs", "/openapi.json", "/redoc",
)
DEMO_USER = {"id": 0, "email": "demo@sightline.local", "name": "Demo Analyst", "role": "admin", "created_at": ""}


class AuthError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _hash(value: str) -> str:
    return hmac.new(SECRET_KEY.encode(), value.encode(), hashlib.sha256).hexdigest()


def normalize_email(email: str) -> str:
    value = str(email or "").strip().lower()
    if not EMAIL_RE.match(value):
        raise AuthError("enter a valid email address")
    return value


def public_path(path: str) -> bool:
    return any(path == prefix.rstrip("/") or path.startswith(prefix) for prefix in PUBLIC_PREFIXES)


def display_name(email: str) -> str:
    local = email.split("@", 1)[0]
    parts = [p for p in re.split(r"[._-]+", local) if p]
    return " ".join(p.capitalize() for p in parts)[:80] or "Analyst"


# ---------------------------------------------------------------- sessions
def create_session(user_id: int, request: Request) -> str:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = _now()
    with connect() as conn:
        conn.execute(
            """INSERT INTO sessions (user_id, token_hash, csrf, created_at, expires_at, ip, user_agent)
               VALUES (?,?,?,?,?,?,?)""",
            (
                user_id, _hash(token), csrf, now.isoformat(),
                (now + timedelta(seconds=SESSION_TTL)).isoformat(),
                request.client.host if request.client else "",
                request.headers.get("user-agent", "")[:300],
            ),
        )
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now.isoformat(),))
    return token


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True,
        samesite="lax", secure=COOKIE_SECURE, path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(COOKIE_NAME, path="/")


def destroy_session(request: Request) -> None:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return
    with connect() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash(token),))


def load_user(request: Request) -> dict[str, Any] | None:
    if not AUTH_ENABLED:
        request.state.user = DEMO_USER
        request.state.session = {"csrf": "dev"}
        return DEMO_USER
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None
    now = _now().isoformat()
    with connect() as conn:
        row = conn.execute(
            """SELECT s.id AS session_id, s.csrf, s.expires_at, u.id, u.email, u.name, u.role, u.created_at
               FROM sessions s JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ? AND s.expires_at > ?""",
            (_hash(token), now),
        ).fetchone()
    if not row:
        return None
    user = {
        "id": row["id"], "email": row["email"], "name": row["name"],
        "role": row["role"], "created_at": row["created_at"],
    }
    request.state.user = user
    request.state.session = {"id": row["session_id"], "csrf": row["csrf"], "expires_at": row["expires_at"]}
    return user


def csrf_guard(request: Request) -> None:
    if not AUTH_ENABLED:
        return
    session = getattr(request.state, "session", None)
    token = request.headers.get("x-csrf-token", "")
    if not session or not token or not hmac.compare_digest(token, str(session.get("csrf", ""))):
        raise HTTPException(status_code=403, detail="invalid CSRF token")


def require_admin(request: Request) -> dict[str, Any]:
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(status_code=401, detail="authentication required")
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin role required")
    return user


# ---------------------------------------------------------------- login tokens
def _send_mail(email: str, subject: str, body: str, link: str, code: str) -> None:
    sent = 0
    if SMTP_HOST:
        try:
            message = EmailMessage()
            message["From"] = SMTP_FROM
            message["To"] = email
            message["Subject"] = subject
            message.set_content(body)
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
                if SMTP_TLS:
                    smtp.starttls()
                if SMTP_USER:
                    smtp.login(SMTP_USER, SMTP_PASSWORD)
                smtp.send_message(message)
            sent = 1
        except Exception:
            sent = 0
    with connect() as conn:
        conn.execute(
            "INSERT INTO outbox (email, subject, body, link, code, created_at, sent) VALUES (?,?,?,?,?,?,?)",
            (email, subject, body, link, code if DEV_MAILBOX else "", _now().isoformat(), sent),
        )


def request_login(email: str, request: Request) -> dict[str, Any]:
    init_db()
    email = normalize_email(email)
    ip = request.client.host if request.client else ""
    now = _now()
    window_start = (now - timedelta(seconds=LOGIN_RATE_WINDOW)).isoformat()
    with connect() as conn:
        recent = conn.execute(
            "SELECT COUNT(*) c FROM login_tokens WHERE (email = ? OR ip = ?) AND created_at > ?",
            (email, ip, window_start),
        ).fetchone()["c"]
        if recent >= LOGIN_RATE_MAX:
            raise AuthError("too many sign-in attempts; wait a few minutes and try again")
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if not user:
            if not ALLOW_SIGNUP:
                raise AuthError("this workspace is invite-only")
            count = conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
            role = "admin" if count == 0 else "analyst"
            conn.execute(
                "INSERT INTO users (email, name, role, created_at) VALUES (?,?,?,?)",
                (email, display_name(email), role, now.isoformat()),
            )
            user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        conn.execute("UPDATE login_tokens SET used_at = ? WHERE email = ? AND used_at IS NULL", (now.isoformat(), email))

    token = secrets.token_urlsafe(32)
    code = f"{secrets.randbelow(1_000_000):06d}"
    expires = now + timedelta(seconds=OTP_TTL)
    link = f"{PUBLIC_URL}/auth/verify?token={token}"
    with connect() as conn:
        conn.execute(
            """INSERT INTO login_tokens (user_id, email, token_hash, code_hash, purpose, expires_at,
                                         created_at, ip)
               VALUES (?,?,?,?,?,?,?,?)""",
            (user["id"], email, _hash(token), _hash(code), "login", expires.isoformat(), now.isoformat(), ip),
        )
    body = (
        f"Sign in to Sightline\n\n"
        f"Open this single-use link (valid {OTP_TTL // 60} minutes):\n{link}\n\n"
        f"Or enter this code in the browser:\n{code}\n\n"
        f"If you did not request this, you can ignore the message.\n"
    )
    _send_mail(email, "Your Sightline sign-in link", body, link, code)
    trace_log("auth", "login", email, "issued single-use sign-in token", "email", email)
    return {
        "email": email,
        "expires_at": expires.isoformat(),
        "dev_code": code if DEV_MAILBOX else "",
        "dev_link": link if DEV_MAILBOX else "",
        "is_new": not bool(user["last_login_at"]),
    }


def verify_magic_token(token: str) -> dict[str, Any]:
    token = str(token or "").strip()
    if not token:
        raise AuthError("missing sign-in token")
    now = _now().isoformat()
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM login_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
            (_hash(token), now),
        ).fetchone()
        if not row:
            raise AuthError("this sign-in link is invalid or has expired")
        conn.execute("UPDATE login_tokens SET used_at = ? WHERE id = ?", (now, row["id"]))
        user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, row["user_id"]))
    return dict(user)


def verify_otp(email: str, code: str) -> dict[str, Any]:
    email = normalize_email(email)
    code = str(code or "").strip()
    if not re.fullmatch(r"\d{6}", code):
        raise AuthError("enter the 6-digit code from the email")
    now = _now()
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM login_tokens WHERE email = ? AND used_at IS NULL AND expires_at > ? "
            "ORDER BY id DESC LIMIT 1",
            (email, now.isoformat()),
        ).fetchone()
        if not row:
            raise AuthError("this code is invalid or has expired")
        if int(row["attempts"]) >= OTP_MAX_ATTEMPTS:
            raise AuthError("too many incorrect attempts; request a new code")
        if not hmac.compare_digest(str(row["code_hash"]), _hash(code)):
            conn.execute("UPDATE login_tokens SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
            raise AuthError("that code is not correct")
        conn.execute("UPDATE login_tokens SET used_at = ? WHERE id = ?", (now.isoformat(), row["id"]))
        user = conn.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now.isoformat(), row["user_id"]))
    return dict(user)


def latest_outbox(email: str | None = None) -> list[dict[str, Any]]:
    if not DEV_MAILBOX:
        return []
    with connect() as conn:
        if email:
            rows = conn.execute(
                "SELECT * FROM outbox WHERE email = ? ORDER BY id DESC LIMIT 1", (email.lower(),)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM outbox ORDER BY id DESC LIMIT 20").fetchall()
    return [dict(r) for r in rows]


def user_count() -> int:
    try:
        with connect() as conn:
            return int(conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"])
    except Exception:
        return 0


def list_users() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT id, email, name, role, created_at, last_login_at FROM users ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def login_redirect(next_url: str = "/") -> RedirectResponse:
    target = next_url if next_url.startswith("/") and not next_url.startswith("//") else "/"
    return RedirectResponse(f"/login?next={target}", status_code=303)


def safe_next(value: str | None) -> str:
    return value if value and value.startswith("/") and not value.startswith("//") else "/"
