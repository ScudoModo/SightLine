# Architecture

## Data flow

```
raw log line
   │
   ├─ parser      source-specific -> dict
   ├─ normalize   -> Event (typed, UTC, capped)
   ├─ SQLite      events table (WAL, indexed on ts/src_ip)
   │
   ├─ detect      rules.yaml -> Alert[]
   ├─ correlate   entity + time window -> incident group
   ├─ enrich      events + asset + process chain -> context
   ├─ guard       sanitise, wrap, scan -> injection hits
   ├─ analyst     context -> AnalystVerdict (model or fallback)
   ├─ MITRE       validate IDs -> list[Technique]
   ├─ persist     incidents, alerts, trace
   └─ report      Markdown -> reports/ + dashboard
```

Each stage is a pure function over pydantic models where possible, which is why
the whole pipeline can run in tests with no HTTP server and no model.

## Data contracts

| Model | File | Notes |
|---|---|---|
| `Event` | `app/models.py` | one per normalised log line; `raw` keeps the original |
| `Alert` | `app/models.py` | rule hit with event ids and severity |
| `Incident` | `app/models.py` | persisted incident, timeline, MITRE, narrative |
| `AnalystVerdict` | `app/models.py` | strict schema the model must satisfy |
| `TraceRecord` | `app/models.py` | append-only evidence row |

`AnalystVerdict` is the trust boundary between model output and the application:

```python
class AnalystVerdict(BaseModel):
    verdict: Literal["malicious", "suspicious", "benign"]
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    mitre: list[Technique]
    narrative: str = Field(min_length=20, max_length=2000)
    next_steps: list[str]
```

Invalid JSON, missing fields or out-of-range values fail validation. The analyst
retries twice with a repair instruction, then uses the deterministic verdict.

## Detection engine

A rule is a YAML mapping with:

- `id`, `title`, `severity`, `mitre`
- `match`: exact / list / `regex` / `in` / `not` field predicates
- optional `any_of`: alternative clauses (each also satisfies `match`)
- `condition`: `count`, `distinct` or `sequence`, plus `within`
- optional `group_by`: defaults to the event's entity

The engine loads rules once per file version (`lru_cache` keyed on mtime), then
evaluates each rule per entity. `answer_key.yaml` is written independently and
used only by `app.cli eval`; the engine never reads it.

### Why rules, not anomaly detection

The project is about the agent layer. Simple, explainable rules make the agent's
marginal contribution measurable: if a rule fires, a human can check it. A
learned detector would make errors harder to attribute.

## Agent design

| Stage | Input | Output | Side effects |
|---|---|---|---|
| detector | events, rules | alerts | trace row |
| correlator | alerts | groups | trace row |
| enricher | group | context | trace row |
| guard | context text | hits | trace row if hits |
| analyst | context | verdict | trace row |
| reporter | incident | Markdown | trace row, file |

The analyst is the only component that calls `LLM.generate`. The orchestrator
applies the severity floor after the model returns, so a manipulated or
hallucinated "low" cannot downgrade a critical detection.

## Guardrails

1. `sanitize()` normalises control characters and caps length.
2. `wrap_untrusted()` surrounds every field with explicit delimiters.
3. `find_injections()` matches a curated corpus of instruction-override patterns.
4. `assert_safe()` scans model output for canary strings and forbidden markers.
5. `validate_mitre()` drops technique IDs outside the local ATT&CK subset.
6. `ToolBox` exposes exactly four read-only functions.

See [threat_model.md](threat_model.md) and [owasp_llm.md](owasp_llm.md).

## Persistence

SQLite in WAL mode, four tables: `events`, `alerts`, `incidents`, `trace`.
Writes use short-lived connections; reads are simple SELECTs. Additive migrations
run at startup so an older database keeps working after an upgrade.

Why SQLite: zero-install portability, enough for a laptop demo and a few hundred
thousand events. The loader is the only module that touches SQL, so swapping in
Postgres is a contained change.

## Performance notes

| Concern | Mitigation |
|---|---|
| YAML parsing on every run | `lru_cache` keyed on file mtime |
| N+1 inserts for events | `executemany` batch |
| Slow CPU inference | 25-event / 2,000-char prompt caps, timeout, fallback |
| Large trace table | indexed sequence, SSE cursor `since`, 100-row page |
| Dashboard load | server-rendered HTML, one CSS file, no JS framework |
| Report writes | one Markdown file per incident, git-ignored |

Measured triage time on the fixture with the deterministic backend is roughly
80–95 ms per incident on a mid-range laptop. Model time depends entirely on the
backend; the timeout bounds it.

## Extension points

- **New log source:** add a parser in `app/ingest/parsers.py`, map to `Event`.
- **New rule:** edit `rules.yaml`; no code change.
- **New model provider:** subclass or add a branch in `app/agents/llm.py`
  (`generate(system, prompt) -> LLMResult`).
- **New tool:** add to `ToolBox` and `ALLOWED`; keep it read-only.
- **New output:** implement a reporter function; the orchestrator calls one.

## Failure modes

| Failure | Behaviour |
|---|---|
| Ollama not running | `LLM("auto")` selects deterministic |
| Model returns invalid JSON | 2 retries, then deterministic verdict |
| Model times out | exception caught, deterministic verdict |
| Canary in output | output rejected, deterministic verdict |
| Database locked | 30 s timeout, WAL allows concurrent reads |
| Rule file invalid | `doctor` and startup surface the parse error |
| No events | `run` exits with a clear "seed first" message |
| Report path escape | `resolve().is_relative_to(REPORTS_DIR)` check |
