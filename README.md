# SOC-in-a-Box

An AI-agent incident triage pipeline for a controlled cybersecurity lab.
Deterministic rules detect; an LLM agent correlates, triages, maps to MITRE
ATT&CK and writes the incident report — with a guardrail layer that treats every
log line as hostile input.

> Defensive security only. The included lab scenario is generated data; nothing
> in this repo attacks a third party.

## What it does

```
fixture / replay ──► parsers ──► normalizer ──► SQLite
                                                 │
                                     detector (6 YAML rules)
                                                 │
                                  correlate ──► enrich ──► analyst (LLM)
                                                 │              │
                                          MITRE mapper ◄────────┘
                                                 │
                                        report + dashboard
```

Every stage appends a record to `evidence/trace.jsonl`, which the dashboard's
**Trace** page streams live.

## Quickstart

```powershell
.\scripts\bootstrap.ps1      # venv + deps + seed
.\scripts\test.ps1           # 44 tests
.\scripts\eval.ps1           # precision / recall vs answer key
.\scripts\demo.ps1           # seed, triage, serve http://127.0.0.1:8000
```

The demo works with no model installed (deterministic backend) and switches to
Ollama automatically when it is running.

## Stack

| Layer | Choice |
|---|---|
| Runtime | Python 3.12, FastAPI, SQLite (WAL) |
| UI | Jinja2 + Tailwind CDN + SSE (no Node build step) |
| Model | Ollama `qwen2.5:3b` locally, or any OpenAI-compatible endpoint; deterministic fallback |
| Tests | pytest, 49 tests including a 20-payload injection corpus and a fake-model server |

## Model backends

The analyst picks a backend at runtime:

1. **Ollama** — if `127.0.0.1:11434` answers.
2. **OpenAI-compatible** — if `OPENAI_API_KEY` is set (LM Studio, vLLM, Groq,
   OpenAI: set `OPENAI_BASE_URL` and `OPENAI_MODEL`).
3. **Deterministic** — rules-only triage, always available.

Each incident records which backend answered, and `tests/test_llm_backend.py`
drives the full model path against a local stand-in server, so the integration is
verified even on a machine with no model installed.

## Security design

- **Log data is untrusted.** Every field is sanitised, length-capped and wrapped
  in `<<UNTRUSTED>>` delimiters. The system prompt forbids following it.
- **Output contract.** The analyst must return JSON matching a pydantic schema;
  invalid output is retried twice, then the deterministic fallback takes over.
- **Read-only tools.** The agent can call exactly four tools, all database or
  static lookups. No shell, no HTTP, no writes.
- **Canary checks.** Model output is scanned for injection markers before it is
  accepted.
- **Provenance.** Each incident records which backend produced it
  (`qwen2.5:3b` vs `deterministic-rules`) so evaluation cannot be fooled.

See `docs/threat_model.md` and `docs/owasp_llm.md`.

## Layout

```
app/
  ingest/    parsers (auditd, cowrie, sysmon) -> normalize -> SQLite
  detect/    engine.py, rules.yaml, answer_key.yaml
  agents/    correlator, enricher, analyst, mitre, reporter, guard, tools
  web/       templates + static assets
  cli.py     seed | run | serve | eval | reset
tests/       unit, contract, injection and API tests
scripts/     bootstrap, test, eval, demo
docs/        threat model, OWASP LLM mapping, demo script, evaluation
evidence/    trace.jsonl (append-only) + step records
reports/     generated incident reports (Markdown)
```

## Rules shipped

| ID | Detection | Severity | ATT&CK |
|---|---|---|---|
| R-001 | SSH brute force (>=8 fails / 120 s) | high | T1110 |
| R-002 | Successful login after brute force | critical | T1110, T1078 |
| R-003 | Encoded PowerShell | high | T1059.001 |
| R-004 | LOLBin download (certutil/bitsadmin/certreq) | high | T1105 |
| R-005 | Port sweep (>=15 ports / 120 s) | medium | T1046 |
| R-006 | Web shell written under a web root | critical | T1505.003 |

## Results

Run `.\scripts\eval.ps1` — current fixture scores precision 1.0, recall 1.0,
6/6 expected rules matched across 3 incidents. See `docs/evaluation.md`.

## Lab

`lab/attack_playbook.md` documents the equivalent live scenario (Kali VM on a
VMware host-only network) for capturing real logs; the shipped fixture mirrors
its event sequence so the demo never depends on a VM.
