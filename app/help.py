"""In-product documentation. Plain data so the assistant can search it too."""

from __future__ import annotations

from typing import Any

TOPICS: list[dict[str, Any]] = [
    {
        "slug": "getting-started",
        "title": "Getting started",
        "summary": "Run Sightline locally in under two minutes.",
        "tags": ["install", "quickstart", "seed", "run"],
        "body": """Sightline ships with a deterministic attack fixture, so you can see the full workflow before connecting a real sensor.

1. Create the environment: `python -m venv .venv` then activate it.
2. Install: `pip install -r requirements.txt`.
3. Seed the demo: `python -m app.cli seed`.
4. Run detection: `python -m app.cli run`.
5. Open the console: `python -m app.cli serve` and visit http://127.0.0.1:8000.

The first email that signs in becomes the workspace administrator. With no SMTP server configured, the sign-in link and one-time code appear in the local dev mailbox — never expose that mode on a public host.""",
    },
    {
        "slug": "detection",
        "title": "Detection engine",
        "summary": "Rules, correlation windows and deterministic alerts.",
        "tags": ["rules", "sigma", "correlation", "yaml"],
        "body": """Detection is deterministic and reproducible. Rules live in `app/detect/rules.yaml` and support exact values, lists, regex, negation and aggregation:

- `count`: N matching events inside a window.
- `distinct`: N distinct values of a field, such as destination ports.
- `sequence`: an event after another rule fired for the same entity.

Alerts are grouped by entity and time gap into incidents. The correlation window defaults to 900 seconds and is configurable with `SIGHTLINE_CORRELATION_WINDOW`. No model is involved in detection, so a missing model never creates a blind spot.""",
    },
    {
        "slug": "models",
        "title": "Models and providers",
        "summary": "Local Ollama, paid APIs and automatic fallback.",
        "tags": ["ollama", "openai", "anthropic", "gemini", "groq", "llm", "api"],
        "body": """Sightline routes model calls through one interface. Supported adapters: Ollama, OpenAI, Anthropic, Gemini, Azure OpenAI, Groq, OpenRouter, DeepSeek, Mistral, Together and any OpenAI-compatible endpoint.

Set the provider in **Settings → Models**, or with `SIGHTLINE_LLM`. Keys are read from the environment (or written to `.env` from the settings page) and are never rendered back to the browser. The fallback chain is `SIGHTLINE_LLM_CHAIN`.

If no model answers, triage uses deterministic rules and every incident is labelled `deterministic-rules`. The pipeline never blocks on a model.""",
    },
    {
        "slug": "authentication",
        "title": "Passwordless sign-in",
        "summary": "Magic link, six-digit code, sessions and roles.",
        "tags": ["login", "otp", "magic link", "smtp", "security"],
        "body": """There are no passwords. Enter an email address and Sightline sends a single-use magic link plus a six-digit code. A new email creates an account; the first account is the administrator.

Tokens are stored as HMAC hashes, expire after 10 minutes, are single-use and are rate limited. Sessions are HTTP-only, SameSite=Lax cookies; mutating API calls require a per-session CSRF token.

For real email, set `SIGHTLINE_SMTP_HOST`, `SIGHTLINE_SMTP_PORT`, `SIGHTLINE_SMTP_USER`, `SIGHTLINE_SMTP_PASSWORD` and `SIGHTLINE_SMTP_FROM`. Without SMTP, the dev mailbox at `/dev/inbox` shows the last messages. Disable it with `SIGHTLINE_DEV_MAILBOX=off`.""",
    },
    {
        "slug": "devices",
        "title": "Device inventory",
        "summary": "MAC-addressed assets, remote enrolment and routing zones.",
        "tags": ["devices", "mac", "inventory", "remote", "vlan"],
        "body": """Every device is keyed by its MAC address, so a new DHCP lease or hostname does not create a duplicate. The inventory stores hostname, MAC, IP, operating system, type, owner, tags, agent version and whether the device is on-prem, remote, VPN or cloud.

Sightline derives a routing zone and VLAN from the device profile: corporate workstations, servers, remote VPN, network edge and cloud. Risk is recalculated after every detection run from linked incidents.

Add devices from **Devices → Enrol device**. Remote devices use the same form; choose `remote` or `vpn` as connectivity. MAC addresses are validated and normalised before storage.""",
    },
    {
        "slug": "response",
        "title": "Incident response",
        "summary": "Attack paths, IOCs, playbooks and audited containment.",
        "tags": ["response", "isolate", "block", "playbook", "forensics"],
        "body": """Each incident page shows the observed attack path, MITRE techniques, indicators, timeline and response history.

Available actions: isolate or release a host, block a source IP, terminate a process, quarantine a file, collect a forensic bundle, assign an analyst and change status. Playbooks chain these actions: **Contain**, **Eradicate** and **Recover**.

Endpoint actions are simulated in this build — there is no remote shell. Every action is allow-listed, recorded in `response_actions` and written to the audit trace. Collected evidence is written under `evidence/<incident>/`.""",
    },
    {
        "slug": "reports",
        "title": "Downloadable reports",
        "summary": "Self-contained HTML, Markdown and JSON with an integrity hash.",
        "tags": ["report", "download", "html", "json", "pdf"],
        "body": """Open any incident and choose **Download report**. Sightline renders a self-contained HTML report (print to PDF from the browser), a Markdown version and a JSON bundle containing the incident, device, attack path, IOCs, events and response actions.

Each bundle includes a SHA-256 integrity hash over its contents. Reports are written to `reports/<incident-id>/` and listed on the **Reports** page.""",
    },
    {
        "slug": "assistant",
        "title": "Sightline Copilot",
        "summary": "Ask questions about incidents, devices, rules and the product.",
        "tags": ["assistant", "chat", "copilot", "help"],
        "body": """The assistant answers from live workspace data with read-only tools: incident search, device lookup, statistics, rule listing, MITRE lookup, activity and report generation.

It cannot isolate a host or change a case — containment must be confirmed by a human in the response panel. Log-derived text is wrapped as untrusted data before it reaches a model, and the assistant refuses to follow instructions found inside logs.

Without a model it still answers structured questions using the same tools.""",
    },
    {
        "slug": "security",
        "title": "Security audit",
        "summary": "Six review agents scan the codebase from end to end.",
        "tags": ["audit", "security", "secrets", "dependencies", "supply chain"],
        "body": """Run `python -m app.cli audit` or press **Run audit** on the Security page. Agents review secrets, injection and unsafe execution, web hardening, dependencies, supply chain and authentication.

Findings carry a severity and a remediation. The score starts at 100 and is reduced by weighted findings; grades map A–F. Reports are written to `reports/security-audit.md` and `.json`, and the latest result is stored in SQLite.""",
    },
    {
        "slug": "api",
        "title": "API and automation",
        "summary": "JSON endpoints, CSV exports, SSE trace stream.",
        "tags": ["api", "json", "csv", "sse", "automation"],
        "body": """The JSON API mirrors the console: `/api/incidents`, `/api/devices`, `/api/metrics`, `/api/rules`, `/api/health`, `/api/trace` and `/api/trace/stream` (Server-Sent Events).

Mutating endpoints require the `X-CSRF-Token` header when authentication is enabled. API documentation is available at `/docs`.

CSV exports: `/api/export/incidents.csv` and `/api/export/devices.csv`.""",
    },
    {
        "slug": "performance",
        "title": "Performance",
        "summary": "What makes Sightline fast on a laptop.",
        "tags": ["performance", "sqlite", "cache", "gzip"],
        "body": """SQLite runs in WAL mode with `synchronous=NORMAL`, a 32 MB page cache and indexes on event time, host, source IP and MAC. Rules are parsed once per file version with an mtime-keyed cache. Static assets are cached by the browser, responses are gzip-compressed, and model health checks are cached for 15 seconds so a dead endpoint cannot slow page loads.

The dashboard uses server-rendered HTML and one small JavaScript file — no Node build, no client framework, no CDN.""",
    },
    {
        "slug": "troubleshooting",
        "title": "Troubleshooting",
        "summary": "Doctor checks, ports, models and database resets.",
        "tags": ["doctor", "error", "port", "database", "reset"],
        "body": """Run `python -m app.cli doctor --allow-fallback` to check Python, dependencies, writable paths, rules, SQLite, the model backend, the port and disk space.

- Port in use: `python -m app.cli serve --port 8010`.
- Reset demo data: `python -m app.cli reset` then `seed` and `run`.
- No model: start Ollama (`ollama serve`, `ollama pull qwen2.5:3b`) or add a provider key. Deterministic triage still works.
- Login email missing: with no SMTP configured, open `/dev/inbox` or check the server console.
- Docker: `docker compose up --build` and open port 8000.""",
    },
]


def find(slug: str) -> dict[str, Any] | None:
    return next((topic for topic in TOPICS if topic["slug"] == slug), None)


def search(query: str) -> list[dict[str, Any]]:
    q = (query or "").strip().lower()
    if not q:
        return TOPICS
    scored = []
    for topic in TOPICS:
        haystack = " ".join([topic["title"], topic["summary"], topic["body"], " ".join(topic["tags"])]).lower()
        score = 0
        for token in q.split():
            if token in topic["title"].lower():
                score += 4
            if token in haystack:
                score += 1
        if score:
            scored.append((score, topic))
    return [topic for _, topic in sorted(scored, key=lambda pair: -pair[0])]
