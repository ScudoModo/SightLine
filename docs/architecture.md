# Architecture

Sightline is a single Python process: FastAPI serves the console and JSON API,
Jinja renders pages, SQLite stores state, and a deterministic pipeline produces
incidents. There is no Node build, no message broker and no external database.

## Request path

```
browser
  |  HTTP + SSE
  v
FastAPI (app/main.py)
  |-- auth gate + CSRF + security headers
  |-- page routes (Jinja templates)
  |-- JSON API
  |-- report downloads
  v
app/incidents.py, app/devices.py, app/response.py, app/reporting.py
  v
SQLite (data/sightline.db, WAL)
```

The auth gate is the first middleware. It loads the session cookie, redirects
unauthenticated page requests to `/login`, and returns `401` for protected API
calls. Public paths are limited to login, static assets, health, the dev inbox
and API docs.

## Ingest

`app/ingest/parsers.py` understands three formats:

- **auditd** key/value text (`type=USER_AUTH ...`);
- **Cowrie** newline-delimited JSON;
- **Sysmon** JSON exports.

`app/ingest/normalize.py` maps each record onto the `Event` contract:

| Field | Meaning |
|---|---|
| `ts` | timezone-aware UTC timestamp |
| `host` | source hostname |
| `source` | `auditd`, `cowrie` or `sysmon` |
| `kind` | normalised event type |
| `user`, `process`, `parent` | identity and process context |
| `src_ip`, `dst_ip`, `dst_port` | network context |
| `path`, `cmdline` | file and command context |
| `mac` | source MAC when the log provides one |
| `raw` | preserved original fields |

Strings are capped, timestamps are normalised, and unknown fields stay in `raw`
so detection can ignore them safely.

`app/ingest/loader.py` writes events in a transaction and can reset the table
for a clean fixture load.

## Detection

`app/detect/engine.py` loads declarative rules from `app/detect/rules.yaml`.
Each rule has an entity, a time window, a severity, ATT&CK hints and one of
three condition types:

- **count** - N matching events in the window;
- **distinct** - N distinct values of a field;
- **sequence** - an ordered pair of events.

The engine emits `Alert` records. Severity is a floor: later stages can raise it
but not lower it.

## Correlation and enrichment

`app/agents/correlator.py` groups alerts by entity and time proximity. Alerts
further apart than `SIGHTLINE_CORRELATION_WINDOW` become separate incidents.
`app/agents/enricher.py` attaches the event window, asset role and process chain,
and `app/devices.py` links the incident to a MAC-keyed device.

## Guard and analyst

`app/agents/guard.py` treats every log field as hostile:

1. sanitise and cap the value;
2. wrap it in `<<UNTRUSTED source=...>> ... <<END UNTRUSTED>>`;
3. scan for instruction-like payloads and record injection hits.

`app/agents/analyst.py` asks the model for a strict JSON verdict. The response is
validated against `AnalystVerdict`; invalid JSON is retried, then the
deterministic fallback takes over. The model may raise severity but may not drop
below the detection floor.

`app/agents/mitre.py` validates technique IDs against a local allow-list.
`app/agents/reporter.py` writes the Markdown report and trace rows.

## Model router

`app/agents/llm.py` implements a provider router:

- `LLM()` picks the first reachable provider in `SIGHTLINE_LLM_CHAIN`;
- each provider adapter speaks its native API (OpenAI-compatible, Anthropic
  Messages, Gemini generateContent, Azure deployments);
- health results are cached briefly so a page render does not probe every key;
- `provider_health()` and `test_provider()` power `/settings` and `/api/providers`;
- `deterministic-rules` is always available and records itself as the model.

Provenance is stored on the incident (`model` column) and included in every
report bundle.

## Response

`app/response.py` builds the attack path from the rules that fired, extracts
IOCs from the incident event window, and exposes allow-listed actions:

```
isolate_host, release_host, block_ip, kill_process, quarantine_file,
collect_forensics, set_status, assign, note, run_playbook
```

Every action is written to `response_actions` and to the trace. Endpoint actions
are simulated; the audit trail is real.

## Reports

`app/reporting.py` produces three views of the same incident:

- `report.html` - self-contained dark HTML with print styles;
- `report.md` - portable Markdown;
- `report.json` - incident, device, attack path, IOCs, events, actions and
  `integrity_sha256`.

The JSON hash covers every field except the hash itself, so a downloaded bundle
can be checked for accidental modification. Report file reads are resolved
inside `REPORTS_DIR` to prevent traversal.

## Authentication

`app/auth.py` implements passwordless login:

- email is normalised and validated;
- a random token and 6-digit code are generated;
- only HMAC-SHA256 hashes are stored;
- tokens expire after 10 minutes, are single-use and are rate limited;
- the first account becomes `admin`, later accounts are `analyst`;
- sessions are random tokens stored as hashes, with a CSRF secret;
- the cookie is HttpOnly, SameSite=Lax and Secure when configured.

Without SMTP, messages are written to the `outbox` table and shown at
`/dev/inbox` on loopback.

## Front end

The UI is server-rendered Jinja with one vendored CSS file and one dependency-free
JavaScript file. There is no CDN, no framework and no build step. JavaScript is
used only for progressive enhancement: fetch-based actions, the command palette,
the assistant chat, the trace stream and modal forms. Mutating requests send the
CSRF token in `X-CSRF-Token`.

## Storage

SQLite tables:

| Table | Purpose |
|---|---|
| `events` | normalised telemetry |
| `alerts` | rule hits |
| `incidents` | correlated, triaged incidents |
| `trace` | append-only agent log |
| `users`, `login_tokens`, `sessions`, `outbox` | auth |
| `devices` | MAC-keyed inventory |
| `response_actions` | audited response history |
| `blocklist` | active indicators |
| `assistant_messages` | copilot history |
| `audit_runs` | code-security audit results |
| `settings` | runtime overrides |

WAL mode keeps reads fast while a pipeline run writes. The database is a single
deployment store, not a multi-tenant service.

## Failure behaviour

- No model: deterministic triage still produces incidents and reports.
- Invalid model output: retry, then deterministic fallback.
- Provider timeout: fall through the chain, record the final backend.
- Missing database: `init_db()` creates the schema on startup.
- Missing report: regenerate it from the database before serving.
- Auth misconfiguration: `/health` reports it; the console stays on loopback by
  default.
