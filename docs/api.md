# HTTP API

Base URL: `http://127.0.0.1:8000`. Interactive OpenAPI docs at `/docs`.

No authentication. Bind to localhost unless you put an authenticated proxy in
front of it.

## Health

```bash
curl http://127.0.0.1:8000/api/health
```

```json
{
  "status": "ok",
  "version": "0.2.0",
  "llm": {"backend": "deterministic", "model": "deterministic-rules", "models": []},
  "counts": {"events": 48, "alerts": 6, "incidents": 3, "critical": 2}
}
```

## Incidents

```bash
curl 'http://127.0.0.1:8000/api/incidents?severity=critical&limit=10'
```

```json
{"total": 2, "items": [{"id": "INC-...", "entity": "10.0.0.66", "severity": "critical"}]}
```

- `severity`: `critical`, `high`, `medium`, `low`
- `limit`: 1–500 (default 100)
- `offset`: ≥ 0

One incident:

```bash
curl http://127.0.0.1:8000/api/incidents/INC-20261130-2CFBFC
```

Unknown id returns `404`.

## Metrics

```bash
curl http://127.0.0.1:8000/api/metrics
```

Includes counts, average triage duration, total duration, injection attempts and
uptime. Useful for a dashboard or a monitoring check.

## Rules and settings

```bash
curl http://127.0.0.1:8000/api/rules
curl http://127.0.0.1:8000/api/settings
```

`/api/settings` never includes secrets; `openai_configured` is a boolean.

## Trace

```bash
curl 'http://127.0.0.1:8000/api/trace?since=40&limit=20'
```

Rows are ordered by sequence number `n`. Each row has `actor`, `task`, `action`,
`tool`, `target`, `result`, `artifacts`.

Live stream:

```bash
curl -N http://127.0.0.1:8000/api/trace/stream
```

Server-Sent Events, one JSON object per `data:` line, keepalive comments every
second. The browser page `/trace` uses this endpoint directly.

## Run and seed

```bash
# run with the configured backend
curl -X POST http://127.0.0.1:8000/api/run

# force a backend for this run
curl -X POST 'http://127.0.0.1:8000/api/run?backend=deterministic'

# regenerate the fixture and reload events
curl -X POST http://127.0.0.1:8000/api/seed
```

`/api/run` is synchronous: it returns when every incident is written. With a
local model on CPU this can take tens of seconds. Unknown backend returns `400`.

## Exports

```bash
curl -O http://127.0.0.1:8000/api/export/incidents.csv
curl -O http://127.0.0.1:8000/reports/incident-INC-20261130-2CFBFC.md
```

Report download rejects path traversal and missing files with `404`.

## Errors

| Status | When |
|---|---|
| `400` | unknown backend |
| `404` | unknown incident or report |
| `422` | invalid query parameter |
| `500` | pipeline failure; check the server log |
