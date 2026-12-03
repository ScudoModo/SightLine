# HTTP API

The console and the API share one FastAPI app. JSON endpoints are under `/api`;
HTML pages are server-rendered. Interactive OpenAPI docs are available at
`/docs` while the app is running.

## Authentication

When `SIGHTLINE_AUTH=on`, every route except the public list below requires a
valid `sightline_session` cookie. Page requests redirect to `/login`; API
requests return `401`.

Public routes:

```
/login, /auth/*, /login/sent, /dev/inbox,
/static/*, /favicon.ico, /favicon.svg,
/health, /api/health, /docs, /openapi.json, /redoc
```

Mutating API calls require the CSRF token from the page's
`<meta name="csrf-token">` in the `X-CSRF-Token` header. The HTML forms include
the token as `_csrf`.

## Health and metadata

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | status, version, counts, model backend |
| GET | `/api/metrics` | triage durations, injection attempts, uptime |
| GET | `/api/settings` | safe configuration; never includes keys |
| GET | `/api/rules` | loaded detection rules |
| GET | `/api/providers` | provider chain, configured/reachable state |
| POST | `/api/providers/select` | save the active provider and overrides |
| POST | `/api/providers/test` | send a connectivity check to one provider |

`POST /api/providers/select` body:

```json
{"provider": "openai", "base": "https://api.openai.com/v1", "model": "gpt-4o-mini", "api_key": "sk-..."}
```

The key is written to `.env` with owner-only permissions and is never returned
by the API. `provider` may also be `auto` or `deterministic`.

## Incidents

| Method | Path | Description |
|---|---|---|
| GET | `/api/incidents` | list; query `severity`, `status`, `q`, `limit`, `offset` |
| GET | `/api/incidents/{id}` | one incident with device, events, path and IOCs |
| GET | `/api/incidents/{id}/actions` | response history |
| POST | `/api/incidents/{id}/actions` | execute an allow-listed action |
| GET | `/incident/{id}/report.html` | dark HTML report |
| GET | `/incident/{id}/report.md` | Markdown report |
| GET | `/incident/{id}/report.json` | JSON bundle with `integrity_sha256` |

Action body:

```json
{"action": "block_ip", "target": "203.0.113.77", "note": "edge firewall"}
```

Allowed actions:

```
isolate_host, release_host, block_ip, kill_process, quarantine_file,
collect_forensics, set_status, assign, note, run_playbook
```

`run_playbook` takes `contain`, `eradicate` or `recover` as the target.
Endpoint actions are simulated; every action is persisted and traced.

## Devices

| Method | Path | Description |
|---|---|---|
| GET | `/api/devices` | list; query `q`, `status`, `connectivity`, `kind` |
| POST | `/api/devices` | enrol a device |
| GET | `/api/devices/{id}` | one device |
| PATCH | `/api/devices/{id}` | update fields |
| DELETE | `/api/devices/{id}` | remove a device |
| POST | `/api/devices/{id}/isolate` | `{"isolated": true}` or `false` |

Create body:

```json
{
  "hostname": "QA-NODE-01",
  "mac": "02:00:00:00:00:01",
  "ip": "10.0.0.99",
  "os": "Ubuntu 24.04",
  "kind": "server",
  "connectivity": "remote",
  "owner": "QA",
  "tags": "qa, remote",
  "notes": "ephemeral test node"
}
```

MAC is required and unique. `kind` is one of `workstation`, `server`, `network`,
`cloud`, `mobile`; `connectivity` is `on-prem`, `remote`, `vpn` or `cloud`;
`status` is `online`, `offline`, `isolated` or `quarantined`.

## Response

| Method | Path | Description |
|---|---|---|
| GET | `/api/blocklist` | active blocks |
| POST | `/api/blocklist` | add an indicator |
| DELETE | `/api/blocklist/{id}` | remove a block |

Block body:

```json
{"indicator": "203.0.113.77", "kind": "ip", "reason": "manual block", "incident_id": "INC-..."}
```

## Assistant

| Method | Path | Description |
|---|---|---|
| POST | `/api/assistant` | `{"message": "show critical incidents"}` |
| GET | `/api/assistant/history` | conversation for the current user |
| DELETE | `/api/assistant/history` | clear the conversation |

The assistant has read-only tools: search incidents, get an incident, list
devices, get a device, explain a rule and search help. It refuses requests to
execute containment, and returns a deterministic answer when no model is
available.

## Code security

| Method | Path | Description |
|---|---|---|
| GET | `/api/security/audit` | latest audit result |
| POST | `/api/security/audit` | run the six agents and write reports |

The response contains `id`, `score`, `grade`, `summary`, `agents` and
`findings`. The same result is written to `reports/security-audit.md` and
`reports/security-audit.json`.

## Trace and exports

| Method | Path | Description |
|---|---|---|
| GET | `/api/trace` | rows; query `since`, `limit` |
| GET | `/api/trace/stream` | SSE stream; query `since` |
| GET | `/api/export/incidents.csv` | incident CSV |
| GET | `/api/export/devices.csv` | device CSV |
| POST | `/api/run` | run the pipeline; optional `?backend=` |
| POST | `/api/seed` | regenerate the fixture and devices |
| GET | `/api/search?q=` | incidents, devices and help for the command palette |

SSE messages are JSON trace rows. The stream sends a keepalive comment every
15 seconds and stops when the client disconnects.

## Errors

JSON errors use:

```json
{"detail": "human-readable message"}
```

Common status codes: `400` invalid input, `401` not signed in, `403` bad CSRF,
`404` missing object, `500` unexpected failure. HTML pages render a themed error
page with a link back to the console.

## Examples

```bash
curl -s http://127.0.0.1:8000/api/health | jq
curl -s http://127.0.0.1:8000/api/incidents?severity=critical | jq
curl -s -X POST http://127.0.0.1:8000/api/run | jq
curl -s http://127.0.0.1:8000/incident/INC-.../report.json | jq .integrity_sha256
```

With auth enabled, sign in through the browser first and reuse the session
cookie; the API does not accept a password.
