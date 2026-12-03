# Changelog

All notable changes to this project. Format based on Keep a Changelog;
versioning follows semantic versioning once the API stabilises.

## [1.0.0] - 2026-12-02

Sightline is the product rebuild of SOC-in-a-Box. The detection pipeline is the
same measured engine; the console, identity, inventory, response and reporting
surfaces are new.

### Added
- **Sightline brand and dark Falcon-style console.** New palette, logo, icons,
  dashboard, incident, device, response, assistant, reports, security, trace,
  settings, health and help pages.
- **Passwordless authentication.** Email magic link plus 6-digit OTP, HMAC-hashed
  single-use tokens, 10-minute expiry, attempt limits, rate limiting, sessions,
  HttpOnly/SameSite cookies, CSRF header guard, first-user admin and SMTP/dev
  mailbox delivery.
- **MAC-keyed device inventory.** Deterministic `DEV-xxxxxxxx` IDs, offline OUI
  vendor lookup, VLAN/subnet routing from kind and connectivity, on-prem/remote/
  VPN/cloud support, add/edit/delete, search, isolation and CSV export.
- **Incident response.** Attack paths, IOC extraction, allow-listed actions,
  contain/eradicate/recover playbooks, blocklist, action history and device
  linkage.
- **Downloadable reports.** Self-contained dark HTML, Markdown and JSON bundles
  with SHA-256 integrity, plus a reports page.
- **Multi-provider AI router.** Ollama, OpenAI, Anthropic, Gemini, Groq,
  OpenRouter, DeepSeek, Mistral, Together, Azure OpenAI and any OpenAI-compatible
  endpoint, with a fallback chain and deterministic first-class mode.
- **Security copilot.** Read-only workspace tools, deterministic answers when no
  model is available, persisted history and refusal of action requests.
- **Code-security audit.** Six review agents (auth, injection, secrets,
  dependencies, web, data), scored Markdown/JSON reports and a console page.
- **In-product help.** 13 searchable operator topics.
- **Command palette, toasts, modal device forms, live SSE trace and provider
  health/test controls.**
- **Product tests.** Auth, device CRUD, response, reports, assistant, audit and
  provider routing, alongside the existing engine and guard suites.
- **Packaging.** `sightline` entry point, Dockerfile, Compose, Makefile,
  PowerShell/bash scripts, CI on Ubuntu and Windows, and a container health job.

### Changed
- Environment prefix is `SIGHTLINE_*`; `SOC_*` remains accepted for paths,
  detection and the legacy Ollama/OpenAI settings.
- Default database is `data/sightline.db`.
- Reports are generated as HTML, Markdown and JSON; the Markdown report remains
  portable.
- The console defaults to passwordless auth and loopback binding.
- The old light "cobalt paper" design was replaced with the dark Sightline UI.
- Obsolete lab, reference and runtime material was removed from the repository.

### Fixed
- Attack-path rule mapping now matches the shipped detections (R-003 execution,
  R-004 C2, R-005 discovery).
- Provider keys accept both `SIGHTLINE_*` and legacy names.
- Settings persists provider base URL and model alongside the key.
- Auth templates import the shared icon macro.
- CSV export includes the incident status column.
- Test database and runtime paths are isolated under `tests/`.

## [0.2.0] - 2026-12-01

### Added
- Cross-platform install: `pyproject.toml`, `Makefile`, bash and PowerShell
  scripts, Dockerfile, Compose file, GitHub Actions CI (Ubuntu + Windows).
- `socbox doctor` environment self-check with JSON output.
- OpenAI-compatible backend alongside Ollama and deterministic triage.
- `/health` and `/settings` pages, `/api/metrics`, `/api/rules`,
  `/api/export/incidents.csv`, pagination and severity filtering.
- Dashboard search and severity chips; per-incident triage duration; injection
  attempt counter.
- Docs: architecture, configuration, API, threat model, OWASP LLM mapping,
  evaluation, demo script, Kali playbook.
- 53 tests, including a fake-model HTTP server, CLI checks, API/export tests.

### Changed
- Trace rows name the responsible agent (`detector`, `correlator`, `enricher`,
  `analyst`, `reporter`, `guard`) instead of `app`.
- Alerts are persisted; dashboard counters read real data.
- Test runs isolate database, reports and evidence under `tests/_runtime`.
- Incident schema carries `injection_hits` and `duration_ms` with additive
  migrations for older databases.

### Fixed
- `any_of` rule clauses were parsed but never applied, so R-004 could not fire.
- auditd timestamps were read from the header only and fell back to "now",
  destroying event order.
- `load_file` rejected `str` paths.
- Tailwind CDN failed to load in restricted networks; replaced with local CSS.
- Tests wrote generated reports into the real `reports/` directory.
- `TemplateResponse` used the deprecated argument order.

## [0.1.0] - 2026-11-30

### Added
- Initial pipeline: auditd/Cowrie/Sysmon ingest, six rules, correlation,
  enrichment, LLM analyst, MITRE mapping, Markdown reports, FastAPI dashboard,
  SSE trace, injection guard and 44 tests.
