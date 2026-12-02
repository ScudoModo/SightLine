# Configuration reference

All settings come from environment variables. A local `.env` file is loaded at
import time; existing environment variables win. Copy `.env.example` to `.env`.

## Model

| Variable | Default | Values | Notes |
|---|---|---|---|
| `SOC_LLM` | `auto` | `auto`, `ollama`, `openai`, `deterministic` | `auto` probes Ollama, then OpenAI, then falls back |
| `SOC_MODEL` | `qwen2.5:3b` | any Ollama model | `qwen2.5:3b` fits CPU-only laptops |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | URL | no trailing slash needed |
| `SOC_LLM_TIMEOUT` | `120` | seconds | after this the deterministic verdict is used |
| `SOC_TEMPERATURE` | `0.2` | 0.0–1.0 | lower is more repeatable |
| `OPENAI_API_KEY` | unset | string | enables the OpenAI-compatible backend |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | URL | LM Studio: `http://127.0.0.1:1234/v1` |
| `OPENAI_MODEL` | `gpt-4o-mini` | string | must exist on the endpoint |

### Recommended setups

**CPU laptop, no downloads:** `SOC_LLM=deterministic`. Fast, zero dependencies,
good for a demo where the point is the pipeline.

**Local model:** install Ollama, `ollama pull qwen2.5:3b`, keep `SOC_LLM=auto`.
First call is slow (model load); subsequent calls are seconds.

**LM Studio / vLLM:**

```env
SOC_LLM=openai
OPENAI_BASE_URL=http://127.0.0.1:1234/v1
OPENAI_API_KEY=lm-studio
OPENAI_MODEL=qwen2.5-7b-instruct
```

**Hosted API:** set `OPENAI_API_KEY` and `OPENAI_MODEL`. Log content leaves the
machine in this mode — do not use it with real sensitive telemetry unless your
policy allows it.

## Detection

| Variable | Default | Notes |
|---|---|---|
| `SOC_CORRELATION_WINDOW` | `900` | seconds; alerts on the same entity further apart become separate incidents |
| `SOC_RULES` | `app/detect/rules.yaml` | rule file path, hot-reloaded on change |
| `SOC_ANSWER_KEY` | `app/detect/answer_key.yaml` | evaluation ground truth |

### Writing a rule

Rules live in `app/detect/rules.yaml`. A rule matches events first, then
aggregates them per entity (source IP, host or user):

```yaml
- id: R-007
  title: Repeated sudo failures
  severity: medium
  mitre: [T1078]
  match: {source: auditd, kind: auth_fail, process: sudo}
  condition: {count: {gte: 5}, within: 300}
```

Alternative match clauses use a rule-level `any_of` (every clause must also
satisfy `match`):

```yaml
- id: R-008
  title: Remote tool download
  severity: high
  mitre: [T1105]
  match: {source: sysmon, kind: process_create}
  any_of:
    - {process: certutil.exe, cmdline: {regex: "urlcache|verifyctl"}}
    - {process: bitsadmin.exe}
  condition: {count: {gte: 1}}
```

Field specs inside `match` and `any_of`:

| Spec | Meaning |
|---|---|
| `value` | exact, case-insensitive |
| `[a, b]` | membership |
| `{regex: "..."}` | regular expression search |
| `{in: [a, b]}` | membership |
| `{not: value}` | negation |

Conditions (one per rule):

| Condition | Meaning |
|---|---|
| `count: {gte: N}` + `within: S` | at least N matching events in S seconds |
| `distinct: {field: F, gte: N}` + `within: S` | at least N distinct values (port sweeps) |
| `sequence: {after: RULE_ID, within: S}` | a later event follows an alert from another rule |

`group_by` defaults to `entity`; set it to a list to group differently. The
`mitre` list is a hint used by the deterministic verdict; the analyst's IDs are
validated separately. After editing, run:

```bash
python -m app.cli eval        # check for regressions
python -m pytest -k detect
```

## Paths

| Variable | Default | Use it when |
|---|---|---|
| `SOC_DB` | `data/soc.db` | database on another volume |
| `SOC_DATA` | `data` | fixture and database root |
| `SOC_REPORTS` | `reports` | reports on a share |
| `SOC_EVIDENCE` | `evidence` | audit trail on a separate disk |
| `SOC_HOME` | repo root | running from an installed package |

Directories are created at import time. A read-only install should point all
four at a writable location.

## Server

| Variable | Default | Notes |
|---|---|---|
| `SOC_HOST` | `127.0.0.1` | use `0.0.0.0` only on a trusted network |
| `SOC_PORT` | `8000` | CLI `--port` overrides |

There is **no authentication**. The default bind is localhost for that reason.
If you expose it, put it behind a reverse proxy with auth and TLS.

## Docker

```bash
docker compose up --build
```

The container runs with `SOC_LLM=deterministic` by default. To use an Ollama
instance on the host:

```yaml
services:
  soc-in-a-box:
    environment:
      SOC_LLM: ollama
      OLLAMA_URL: http://host.docker.internal:11434
```

On Linux, add `extra_hosts: ["host.docker.internal:host-gateway"]`.

Persist data with volumes:

```yaml
    volumes:
      - ./data:/app/data
      - ./reports:/app/reports
      - ./evidence:/app/evidence
```

## Operations

| Task | Command |
|---|---|
| check a machine | `python -m app.cli doctor` |
| reset data | `python -m app.cli reset` |
| re-seed fixture | `python -m app.cli seed` |
| score | `python -m app.cli eval` |
| view settings | `http://127.0.0.1:8000/settings` |
| raw settings | `http://127.0.0.1:8000/api/settings` |

Back up `data/soc.db` and `evidence/trace.jsonl` together: the database holds
state, the trace file is the human-readable audit trail.
