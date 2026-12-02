# Changelog

All notable changes to this project. Format based on Keep a Changelog; versioning
follows semantic versioning once the API stabilises.

## [0.2.0] — 2026-12-01

### Added
- Cross-platform install: `pyproject.toml`, `Makefile`, bash and PowerShell
  scripts, Dockerfile, Compose file, GitHub Actions CI (Ubuntu + Windows).
- `socbox doctor` environment self-check with JSON output.
- OpenAI-compatible backend alongside Ollama and deterministic triage.
- `/health` and `/settings` pages, `/api/metrics`, `/api/rules`,
  `/api/export/incidents.csv`, pagination and severity filtering.
- Dashboard search and severity chips; per-incident triage duration; injection
  attempt counter.
- New visual design: light "cobalt paper" palette (indigo, teal, warm severity
  colours), KPI cards, incident cards, severity bar, responsive layout.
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

## [0.1.0] — 2026-11-30

### Added
- Initial pipeline: auditd/Cowrie/Sysmon ingest, six rules, correlation,
  enrichment, LLM analyst, MITRE mapping, Markdown reports, FastAPI dashboard,
  SSE trace, injection guard and 44 tests.
