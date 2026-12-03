"""Six-agent security review of the codebase, from secrets to supply chain.

The audit is intentionally offline and deterministic: it can run in CI, on a
laptop or in an air-gapped lab. It reports evidence and remediation, never a
vague score alone.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .config import BASE_DIR, REPORTS_DIR
from .db import connect
from .trace import log as trace_log

SKIP_DIRS = {".venv", ".git", "__pycache__", ".pytest_cache", "data", "reports", "evidence", "node_modules", "docs"}
TEXT_SUFFIXES = {".py", ".js", ".html", ".css", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".md", ".txt", ".ps1", ".sh", ".dockerfile"}
WEIGHTS = {"critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0}

SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical"),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "critical"),
    ("openai-key", re.compile(r"\bsk-[A-Za-z0-9]{24,}\b"), "critical"),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "critical"),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "critical"),
    ("generic-secret", re.compile(r"(?i)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*[\"']([^\"']{12,})[\"']"), "high"),
]
SECRET_ALLOW = ("example", "your-", "changeme", "replace", "dummy", "fake", "test", "<", "${", "os.environ", "secret.key", "demo")

DANGEROUS = [
    (re.compile(r"\beval\s*\("), "high", "dynamic code execution with eval()"),
    (re.compile(r"\bexec\s*\("), "high", "dynamic code execution with exec()"),
    (re.compile(r"\bos\.system\s*\("), "high", "shell execution through os.system()"),
    (re.compile(r"subprocess\.[a-z_]+\([^)]*shell\s*=\s*True", re.S), "high", "subprocess with shell=True"),
    (re.compile(r"\bpickle\.loads?\s*\("), "medium", "pickle deserialisation"),
    (re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)", re.S), "medium", "yaml.load without SafeLoader"),
    (re.compile(r"render_template_string\s*\("), "medium", "server-side template rendering from a string"),
    (re.compile(r"execute\s*\(\s*f[\"']"), "medium", "SQL built with an f-string"),
]


def _iter_files(root: Path, suffixes: set[str] | None = None) -> Iterable[Path]:
    for path in root.rglob("*"):
        if not path.is_file() or path.stat().st_size > 500_000:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if suffixes and path.suffix.lower() not in suffixes and path.name.lower() not in {"dockerfile", "makefile"}:
            continue
        yield path


def _finding(agent: str, severity: str, title: str, detail: str, *, file: str = "", line: int = 0,
             remediation: str = "") -> dict[str, Any]:
    return {
        "agent": agent, "severity": severity, "title": title, "detail": detail,
        "file": file, "line": line, "remediation": remediation,
    }


def agent_secrets() -> list[dict[str, Any]]:
    findings = []
    for path in _iter_files(BASE_DIR, {".py", ".js", ".yaml", ".yml", ".toml", ".ps1", ".sh", ".md", ".env"}):
        if path.name in {".env.example", "audit.py"} or "tests" in path.parts:
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            for name, pattern, severity in SECRET_PATTERNS:
                match = pattern.search(line)
                if not match:
                    continue
                value = match.group(1) if match.groups() else match.group(0)
                if any(token in value.lower() for token in SECRET_ALLOW):
                    continue
                findings.append(
                    _finding("Secrets", severity, f"Possible {name} committed",
                             f"A value matching the {name} pattern appears in source.",
                             file=str(path.relative_to(BASE_DIR)), line=number,
                             remediation="Remove the value, rotate the credential, and load it from the environment.")
                )
    return findings


def agent_code() -> list[dict[str, Any]]:
    findings = []
    for path in _iter_files(BASE_DIR / "app", {".py"}):
        if path.name == "audit.py":
            # The audit's own pattern table contains the strings it searches for.
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            if "audit: ignore" in line:
                continue
            for pattern, severity, label in DANGEROUS:
                if pattern.search(line):
                    findings.append(
                        _finding("Code", severity, f"Review {label}",
                                 f"Pattern matched: {line.strip()[:180]}",
                                 file=str(path.relative_to(BASE_DIR)), line=number,
                                 remediation="Use a parameterised API or an allow-list; never pass untrusted input here.")
                    )
    return findings


def agent_web() -> list[dict[str, Any]]:
    findings = []
    main = (BASE_DIR / "app" / "main.py").read_text(encoding="utf-8", errors="replace") if (BASE_DIR / "app" / "main.py").exists() else ""
    required_headers = ["Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"]
    for header in required_headers:
        if header not in main:
            findings.append(
                _finding("Web", "high", f"Missing {header}",
                         "The HTTP response middleware does not set this header.",
                         file="app/main.py", remediation=f"Add {header} in the security-headers middleware.")
            )
    if "GZipMiddleware" not in main:
        findings.append(_finding("Web", "low", "Responses are not compressed", "GZip middleware is not enabled.",
                                 file="app/main.py", remediation="Add GZipMiddleware(minimum_size=500)."))
    if "SameSite" not in (BASE_DIR / "app" / "auth.py").read_text(encoding="utf-8", errors="replace") and "samesite" not in (BASE_DIR / "app" / "auth.py").read_text(encoding="utf-8", errors="replace"):
        findings.append(_finding("Web", "high", "Session cookie lacks SameSite", "Cookies could be sent on cross-site requests.",
                                 file="app/auth.py", remediation="Set samesite='lax' or 'strict'."))
    return findings


def agent_dependencies() -> list[dict[str, Any]]:
    findings = []
    requirements = BASE_DIR / "requirements.txt"
    if requirements.exists():
        for line in requirements.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "==" not in line:
                findings.append(
                    _finding("Dependencies", "low", f"Unpinned dependency: {line.split()[0]}",
                             "The dependency can drift between installs.",
                             file="requirements.txt", remediation="Pin an exact version and update deliberately.")
                )
    try:
        import pip_audit  # type: ignore  # noqa: F401
        audit_note = "pip-audit is available; run it in CI for CVE coverage."
    except ImportError:
        audit_note = "pip-audit is not installed; CVE lookup is a CI follow-up."
    findings.append(
        _finding("Dependencies", "info", "Offline dependency review",
                 f"{audit_note} This audit checks pinning and packaging, not live CVEs.",
                 remediation="Add `pip-audit -r requirements.txt` to the CI workflow.")
    )
    return findings


def agent_supply() -> list[dict[str, Any]]:
    findings = []
    workflow = BASE_DIR / ".github" / "workflows" / "ci.yml"
    if workflow.exists():
        text = workflow.read_text(encoding="utf-8", errors="replace")
        if re.search(r"uses:\s*[^\s]+@v\d", text):
            findings.append(
                _finding("Supply chain", "low", "GitHub Actions pinned to tags, not commit SHAs",
                         "Tags are mutable; a compromised action release could change CI behaviour.",
                         file=".github/workflows/ci.yml",
                         remediation="Pin each action to a full commit SHA and let Dependabot update it.")
            )
        if "permissions:" not in text:
            findings.append(
                _finding("Supply chain", "medium", "CI workflow has no explicit permissions",
                         "The default token may be broader than the workflow needs.",
                         file=".github/workflows/ci.yml", remediation="Add `permissions: contents: read`.")
            )
    dockerfile = BASE_DIR / "Dockerfile"
    if dockerfile.exists():
        text = dockerfile.read_text(encoding="utf-8", errors="replace")
        if not re.search(r"^USER\s+(?!root)", text, re.MULTILINE):
            findings.append(
                _finding("Supply chain", "high", "Container runs as root",
                         "The final image does not switch to a non-root user.",
                         file="Dockerfile", remediation="Create an unprivileged user and add USER app.")
            )
        if "--no-cache-dir" not in text:
            findings.append(_finding("Supply chain", "low", "pip cache left in image", "Image size and attack surface grow.",
                                     file="Dockerfile", remediation="Use pip install --no-cache-dir."))
    for required, severity in (("SECURITY.md", "low"), ("LICENSE", "low"), (".dockerignore", "low")):
        if not (BASE_DIR / required).exists():
            findings.append(_finding("Supply chain", severity, f"Missing {required}",
                                     f"{required} is part of a reviewable repository.",
                                     remediation=f"Add {required}."))
    if not (BASE_DIR / ".github" / "dependabot.yml").exists():
        findings.append(_finding("Supply chain", "low", "Dependabot is not configured",
                                 "Dependency and action updates are manual.",
                                 file=".github/dependabot.yml", remediation="Add a weekly Dependabot configuration."))
    return findings


def agent_auth() -> list[dict[str, Any]]:
    findings = []
    path = BASE_DIR / "app" / "auth.py"
    if not path.exists():
        return [_finding("Auth", "critical", "No authentication module", "The app has no server-side auth.", remediation="Add passwordless auth.")]
    text = path.read_text(encoding="utf-8", errors="replace")
    checks = [
        ("httponly=True", "high", "Session cookie is not HttpOnly"),
        ("samesite=", "high", "Session cookie has no SameSite policy"),
        ("used_at", "medium", "Login tokens are not single-use"),
        ("expires_at", "high", "Login tokens have no expiry"),
        ("LOGIN_RATE_MAX", "medium", "No login rate limit"),
        ("compare_digest", "medium", "Token comparison is not constant-time"),
    ]
    for marker, severity, title in checks:
        if marker not in text:
            findings.append(_finding("Auth", severity, title, f"`{marker}` was not found in app/auth.py.",
                                     file="app/auth.py", remediation="Implement the missing control and add a test."))
    if "secure=COOKIE_SECURE" in text:
        findings.append(
            _finding("Auth", "medium", "Secure cookie flag is opt-in",
                     "Local HTTP development needs Secure=False, but production must set SIGHTLINE_COOKIE_SECURE=on.",
                     file="app/auth.py", remediation="Enable SIGHTLINE_COOKIE_SECURE behind TLS and document the requirement.")
        )
    if "DEV_MAILBOX" in text:
        findings.append(
            _finding("Auth", "medium", "Local dev mailbox is available",
                     "When SMTP is not configured, sign-in codes are shown in the local outbox.",
                     file="app/auth.py", remediation="Set SIGHTLINE_DEV_MAILBOX=off and configure SMTP in production.")
        )
    return findings


def run_audit(actor: str = "audit") -> dict[str, Any]:
    agents = {
        "Secrets": agent_secrets(),
        "Code": agent_code(),
        "Web": agent_web(),
        "Dependencies": agent_dependencies(),
        "Supply chain": agent_supply(),
        "Auth": agent_auth(),
    }
    findings = [finding for items in agents.values() for finding in items]
    penalty = sum(WEIGHTS.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - penalty)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    summary = (
        f"{len(findings)} finding(s) across {len(agents)} agents · "
        f"{sum(1 for f in findings if f['severity'] in {'critical', 'high'})} high or critical"
    )
    created = datetime.now(timezone.utc).isoformat()
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO audit_runs (created_at, actor, score, grade, summary, findings) VALUES (?,?,?,?,?,?)",
            (created, actor, score, grade, summary, json.dumps(findings)),
        )
        run_id = cur.lastrowid
    report = {
        "id": run_id, "created_at": created, "actor": actor, "score": score, "grade": grade,
        "summary": summary, "findings": findings,
        "agents": [
            {"name": name, "findings": items,
             "high": sum(1 for f in items if f["severity"] in {"critical", "high"}),
             "total": len(items)}
            for name, items in agents.items()
        ],
    }
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "security-audit.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (REPORTS_DIR / "security-audit.md").write_text(render_markdown(report), encoding="utf-8")
    trace_log(actor, "security", f"audit-{run_id}", f"security audit score {score} ({grade})", "audit", "app/")
    return report


def latest() -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM audit_runs ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return None
    item = dict(row)
    item["findings"] = json.loads(item.get("findings") or "[]")
    return item


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Sightline security audit",
        "",
        f"**Score:** {report['score']}/100 · **Grade:** {report['grade']}  ",
        f"**Run:** {report['created_at']} by {report['actor']}  ",
        f"**Summary:** {report['summary']}",
        "",
        "## Agent results",
        "",
        "| Agent | Findings | High/Critical |",
        "| --- | ---: | ---: |",
    ]
    for agent in report.get("agents", []):
        lines.append(f"| {agent['name']} | {agent['total']} | {agent['high']} |")
    lines += ["", "## Findings", ""]
    if not report["findings"]:
        lines.append("No findings. Keep the controls covered by tests.")
    for finding in report["findings"]:
        location = f" — `{finding['file']}`" + (f":{finding['line']}" if finding.get("line") else "")
        lines += [
            f"### [{finding['severity'].upper()}] {finding['title']}",
            "",
            f"**Agent:** {finding['agent']}{location}  ",
            f"{finding['detail']}",
            "",
            f"**Remediation:** {finding.get('remediation') or 'Review and fix.'}",
            "",
        ]
    lines += ["---", "", "_Generated offline by Sightline's six review agents._", ""]
    return "\n".join(lines)
