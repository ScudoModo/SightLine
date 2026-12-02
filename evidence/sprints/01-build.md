# Sprint 0-3 build record

Date: 2026-12-01
Agents: orchestrator, builder-backend, test-runner, verifier, security-reviewer

## Scope delivered

Sprints 0-3 from the plan: foundations, ingest, detection, agent triage, plus the
dashboard and hardening that were pulled forward because the pipeline needed a
visible trace.

## Evidence

| Task | Action | Artifact | Result |
|---|---|---|---|
| T01 | scaffold repo | 59 tracked files, git commit `a8708b9` | ok |
| T02 | schemas | `app/models.py` (Event, Alert, Incident, AnalystVerdict, TraceRecord) | ok |
| T03 | trace writer | `app/trace.py`, `evidence/trace.jsonl` | ok |
| T06-T08 | parsers | `app/ingest/parsers.py` (auditd, cowrie, sysmon) | ok |
| T09 | SQLite loader | `app/ingest/loader.py`, `app/db.py` | ok |
| T11-T13 | rules + key | `app/detect/rules.yaml`, `answer_key.yaml` | ok |
| T14 | engine | 6/6 rules fire, 0 false positives | ok |
| T15 | tool layer | `app/agents/tools.py`, 4 allow-listed tools | ok |
| T16-T18 | correlate/enrich/analyse | 3 incidents from 6 alerts | ok |
| T19 | reporter | 3 Markdown reports in `reports/` | ok |
| T20 | LLM abstraction | `app/agents/llm.py` (ollama + deterministic) | ok |
| T21-T23 | API + UI | dashboard, incident page, SSE trace | ok |
| T26-T28 | injection corpus | 20/20 payloads detected | ok |

## Verification

```
53 passed, 1 warning in 7.68s          (pytest)
precision 1.0, recall 1.0, rules 3/3   (app.cli eval)
48 events -> 6 alerts -> 3 incidents   (app.cli run)
```

## Defects found and fixed during the build

1. `any_of` rule clauses were parsed but never applied — R-004 could not fire.
2. auditd timestamp extraction searched the header only; timestamps fell back to
   "now", which silently destroyed event ordering.
3. Alerts were never persisted, so the dashboard counter read 0.
4. `load_file` accepted only `Path`, not `str`.
5. Tailwind CDN did not load in the demo environment — replaced with a vendored
   stylesheet so the UI cannot depend on network access.

Each defect has a regression test where it was testable (engine, parsers, API).

## Known gaps

- No live lab capture yet; the Kali playbook is documented but not executed.
- LLM path runs only when Ollama is online; recorded evaluation used the
  deterministic backend and says so.
- No authentication on the dashboard (localhost-only, lab scope).
