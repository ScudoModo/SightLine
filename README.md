# SOC-in-a-Box

**A self-hosted, AI-agent incident triage pipeline you can run on a laptop.**

Deterministic detection rules watch three log formats. When something fires, a
team of agents correlates the alerts, enriches them with asset context, triages
them with a local LLM, maps them to MITRE ATT&CK, and writes a Markdown report —
while a dashboard streams every step.

> Defensive security only. The shipped scenario is generated data; nothing here
> attacks a third party. See [SECURITY.md](SECURITY.md).

[![CI](https://github.com/your-org/soc-in-a-box/actions/workflows/ci.yml/badge.svg)](https://github.com/your-org/soc-in-a-box/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![License](https://img.shields.io/badge/license-MIT-2dd4bf)
![Tests](https://img.shields.io/badge/tests-53%20passing-7c6bff)
![Node](https://img.shields.io/badge/node-not%20required-4ade80)

![Dashboard](docs/screenshots/home.png)

## Why this exists

Most "AI SOC" demos are a chat box on top of a SIEM. This one is built the other
way around: **detection is deterministic and measurable**, and the model only
does the part models are good at — explaining, prioritising and writing. That
makes the agent's contribution visible, testable and safe to fail.

- **Reproducible.** Same fixture, same six alerts, same three incidents, every run.
- **Auditable.** Every stage writes an append-only trace row with actor, task and artifacts.
- **Hostile by default.** Log fields are treated as attacker-controlled input, not text.
- **Runs anywhere.** No Node, no Docker requirement, no cloud key. Windows, Linux, macOS.

## Quickstart

### Windows (PowerShell)

```powershell
git clone https://github.com/your-org/soc-in-a-box.git
cd soc-in-a-box
.\scripts\bootstrap.ps1     # venv + deps + seed
.\scripts\test.ps1          # 53 tests
.\scripts\demo.ps1          # seed + triage + dashboard
```

### Linux / macOS

```bash
git clone https://github.com/your-org/soc-in-a-box.git
cd soc-in-a-box
./scripts/setup.sh
./scripts/test.sh
./scripts/demo.sh
```

### Docker

```bash
docker compose up --build
# dashboard at http://127.0.0.1:8000
```

### Any Python 3.10+ machine

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt
python -m app.cli doctor     # environment self-check
python -m app.cli seed
python -m app.cli run
python -m app.cli serve
```

Open <http://127.0.0.1:8000>.

> The demo works with **no model installed**: triage falls back to deterministic
> rules and each incident records which backend answered. Install
> [Ollama](https://ollama.com) and `ollama pull qwen2.5:3b` to switch to LLM
> narratives automatically — no config change needed.

## What you see

| Incidents | Agent trace |
|---|---|
| ![Incidents](docs/screenshots/home.png) | ![Trace](docs/screenshots/trace.png) |

| Health self-check | Settings & options |
|---|---|
| ![Health](docs/screenshots/health.png) | ![Settings](docs/screenshots/settings.png) |

Incident detail — narrative, timeline, ATT&CK table and recommended actions:

![Incident](docs/screenshots/incident.png)

Pages: `/` incidents · `/incident/{id}` detail · `/trace` live SSE agent log ·
`/health` environment checks · `/settings` active configuration.

## How it works

```
 fixture / replay / live capture
            │
   ┌────────▼─────────┐
   │ parsers          │  auditd text · Cowrie JSON · Sysmon JSON
   │ normalize        │  one Event schema, UTC, length-capped
   └────────┬─────────┘
            │ SQLite (WAL, indexed)
   ┌────────▼─────────┐
   │ detector         │  6 YAML rules: count / distinct / sequence
   └────────┬─────────┘
            │ alerts
   ┌────────▼─────────┐
   │ correlator       │  group by entity + time window
   ├──────────────────┤
   │ enricher         │  asset role, process chain, event window
   ├──────────────────┤
   │ guard            │  wrap untrusted fields, scan for injection
   ├──────────────────┤
   │ analyst (LLM)    │  JSON verdict, schema-validated, 2 retries
   ├──────────────────┤
   │ MITRE mapper     │  allow-listed technique IDs only
   ├──────────────────┤
   │ reporter         │  Markdown + dashboard + trace rows
   └──────────────────┘
```

Every arrow writes a row to `evidence/trace.jsonl` and the `trace` table. The
**Agent trace** page streams those rows over Server-Sent Events, so a demo
audience sees the pipeline work instead of a spinner.

## Detection rules shipped

| ID | Detection | Severity | ATT&CK |
|---|---|---|---|
| R-001 | SSH brute force (≥8 failures / 120 s) | high | T1110 |
| R-002 | Successful login after brute force | critical | T1110, T1078 |
| R-003 | Encoded PowerShell | high | T1059.001 |
| R-004 | LOLBin download (certutil / bitsadmin / certreq) | high | T1105 |
| R-005 | Port sweep (≥15 ports / 120 s) | medium | T1046 |
| R-006 | Web shell written under a web root | critical | T1505.003 |

Rules are declarative (`app/detect/rules.yaml`): no code change to add one. The
engine supports `count`, `distinct` and `sequence` conditions, time windows,
severity floors and ATT&CK hints. See [docs/configuration.md](docs/configuration.md#writing-a-rule).

## The agent team

| Agent | Responsibility | Model? |
|---|---|---|
| detector | apply rules, emit alerts | no |
| correlator | group alerts into incidents | no |
| enricher | attach events, asset role, process chain | no |
| guard | wrap/sanitise untrusted input, detect injection | no |
| analyst | verdict, severity, confidence, narrative, next steps | **yes** |
| MITRE mapper | validate technique IDs against a local subset | no |
| reporter | Markdown report + evidence trace | no |

Only the analyst calls a model, and it can call exactly four read-only tools:
`get_events`, `get_asset`, `lookup_mitre`, `get_rule`. There is no shell, no
HTTP client and no write primitive in the tool surface.

## Model backends

Selected at runtime, in this order:

1. **Ollama** — if `127.0.0.1:11434` answers (`qwen2.5:3b` by default).
2. **OpenAI-compatible** — if `OPENAI_API_KEY` is set (LM Studio, vLLM, Groq, OpenAI).
3. **Deterministic** — rules-only triage, always available, never blocks a demo.

```powershell
python -m app.cli run --backend ollama
python -m app.cli run --backend deterministic
```

Provenance is stored per incident (`model` column, shown on the dashboard and in
each report), so an evaluation can never confuse the two.

## Security design

Log data is attacker-controlled. The pipeline assumes the attacker knows the
prompt and is trying to manipulate the verdict.

- **Untrusted wrapping.** Fields are sanitised, capped at 2,000 characters and
  wrapped in `<<UNTRUSTED source=...>> … <<END UNTRUSTED>>`.
- **Instruction/data separation.** The system prompt forbids following content
  inside untrusted blocks.
- **Output contract.** The analyst must return JSON matching a pydantic schema.
  Invalid output is retried twice, then the deterministic fallback takes over.
- **Canary scan.** Model output is checked for injection markers before acceptance.
- **Severity floor.** Detection severity is a lower bound; the model can raise it,
  not drop it.
- **ATT&CK allow-list.** Invented technique IDs are dropped.
- **Read-only tools.** Four allow-listed lookups; no shell, network or writes.
- **XSS-safe UI.** Jinja autoescaping; logs and narratives are never rendered as HTML.

20 injection payloads are asserted in `tests/test_guard.py`, and
`tests/test_injection.py` proves hostile log content cannot change a verdict.
Full mapping: [docs/owasp_llm.md](docs/owasp_llm.md) · threat model:
[docs/threat_model.md](docs/threat_model.md).

## Evaluation

Run `python -m app.cli eval`. On the shipped fixture (48 events, 6 rules,
3 labelled incidents):

| Metric | Value |
|---|---|
| Precision | **1.000** |
| Recall | **1.000** |
| Rule sets exact | **3/3** |
| Severity match | **3/3** |
| False positives on benign traffic | **0** |
| Injection payloads detected | **20/20** |

These are results on one labelled scenario, not a claim of production accuracy.
The method and caveats are in [docs/evaluation.md](docs/evaluation.md).

## Configuration

Copy `.env.example` to `.env`; every value is optional.

| Variable | Default | Purpose |
|---|---|---|
| `SOC_LLM` | `auto` | `auto`, `ollama`, `openai`, `deterministic` |
| `SOC_MODEL` | `qwen2.5:3b` | Ollama model |
| `OLLAMA_URL` | `http://127.0.0.1:11434` | local endpoint |
| `SOC_TEMPERATURE` | `0.2` | model temperature |
| `SOC_LLM_TIMEOUT` | `120` | seconds before fallback |
| `OPENAI_API_KEY` | — | enables any OpenAI-compatible endpoint |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | endpoint URL |
| `OPENAI_MODEL` | `gpt-4o-mini` | remote model |
| `SOC_CORRELATION_WINDOW` | `900` | seconds; alerts further apart split |
| `SOC_DB` | `data/soc.db` | SQLite path |
| `SOC_DATA` / `SOC_REPORTS` / `SOC_EVIDENCE` | repo dirs | storage roots |
| `SOC_HOST` / `SOC_PORT` | `127.0.0.1` / `8000` | bind address |

Full reference: [docs/configuration.md](docs/configuration.md).

## CLI

```
socbox doctor [--json]        environment checks for a fresh clone
socbox seed                   generate and load the fixture
socbox run [--backend B]      detect + correlate + triage + report
socbox serve [--port 8000]    dashboard
socbox eval                   score against the answer key
socbox reset                  clear the database
```

On Windows without an installed entry point, use
`python -m app.cli <command>`.

## HTTP API

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | status, backend, counts |
| GET | `/api/incidents` | paginated list (`severity`, `limit`, `offset`) |
| GET | `/api/incidents/{id}` | one incident |
| GET | `/api/metrics` | triage durations, injection attempts, uptime |
| GET | `/api/settings` | safe configuration view |
| GET | `/api/rules` | loaded detection rules |
| GET | `/api/trace` | trace rows (`since`, `limit`) |
| GET | `/api/trace/stream` | SSE live trace |
| GET | `/api/export/incidents.csv` | CSV export |
| POST | `/api/run` | run the pipeline (`?backend=`) |
| POST | `/api/seed` | regenerate fixture |
| GET | `/reports/{name}.md` | Markdown report |

Interactive docs: <http://127.0.0.1:8000/docs>.

## Project layout

```
app/
  ingest/     parsers (auditd, cowrie, sysmon) -> normalize -> SQLite
  detect/     engine.py, rules.yaml, answer_key.yaml
  agents/     correlator, enricher, analyst, mitre, reporter, guard, tools
  web/        templates + vendored CSS
  cli.py      doctor | seed | run | serve | eval | reset
tests/        53 unit, contract, injection, API and CLI tests
scripts/      bootstrap/test/demo/eval (PowerShell and bash)
docs/         architecture, threat model, OWASP mapping, configuration, demo, evaluation
evidence/     append-only trace.jsonl + build records
reports/      generated incident reports (Markdown, git-ignored)
lab/          Kali playbook for a real VMware capture
```

## Testing

```bash
python -m pytest              # 53 tests
python -m pytest -k guard     # injection corpus
python -m app.cli eval        # detection quality
```

CI runs the suite on Ubuntu and Windows, then runs the pipeline and evaluation
with the deterministic backend, so no model or secret is required.

## Using your own logs

```python
from app.ingest.loader import load_file
print(load_file("data/fixtures/capture.jsonl", reset=True))
```

Supported inputs: auditd text (`type=USER_AUTH ...`), Cowrie JSON lines, Sysmon
JSON/EVTX-exported JSON. Unknown fields are preserved in `raw` and ignored by
detection. See [docs/architecture.md](docs/architecture.md#ingest).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `running scripts is disabled on this system` | `powershell -ExecutionPolicy Bypass -File .\scripts\demo.ps1` |
| `python` not found | Install Python 3.10+ and tick "Add to PATH"; use `py -3` if the launcher exists |
| Port 8000 in use | `python -m app.cli serve --port 8080`, or `SOC_PORT=8080` |
| Model never answers | `ollama serve` in another terminal, `ollama pull qwen2.5:3b`; or keep deterministic |
| `permission denied` on data/reports | Point `SOC_DATA`, `SOC_REPORTS`, `SOC_EVIDENCE` at writable paths |
| Empty dashboard after `serve` | Run `python -m app.cli seed` (or press **Run pipeline**) |
| `pip` is old / build errors | `python -m pip install --upgrade pip` and re-run bootstrap |
| Docker container healthy but no model | Expected: Compose defaults to deterministic; see [docs/configuration.md](docs/configuration.md#docker) |

Run `python -m app.cli doctor` first — it names the failing check instead of
raising a traceback.

## Publishing your fork

1. Replace `your-org` in the README badges, `pyproject.toml` URLs and
   `.github/workflows/ci.yml` if needed.
2. `git init && git add -A && git commit -m "Initial commit"`.
3. Push to GitHub; CI runs automatically on push and pull request.
4. Enable **Settings → Pages** if you want to host the docs, or link the
   screenshots from the repo.

## Roadmap

- [ ] Sigma rule import
- [ ] OpenSearch / Elastic output
- [ ] Live EVTX tailing on Windows
- [ ] Incident acknowledgement and notes
- [ ] Multi-model comparison (same incident, two analysts)
- [ ] Auth for non-localhost deployments

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first — it covers the test contract, rule authoring and the evidence trace.

## License

MIT. See [LICENSE](LICENSE).
