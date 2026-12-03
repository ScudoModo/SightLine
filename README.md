# Sightline

**See the attack before it spreads.** A compact, self-hosted XDR console for
detection, triage, response and reporting — built to run on a laptop, a lab
server or a container.

Sightline watches auditd, Cowrie and Sysmon telemetry, correlates alerts into
incidents, maps them to MITRE ATT&CK, and gives an analyst one place to
investigate a host, contain the incident and download the evidence. A
multi-provider AI layer writes the narrative when a model is available; the
deterministic rule engine keeps working when it is not.

> **Defensive and read-only by design.** The shipped scenario is generated
> data. Endpoint containment is simulated and audited; there is no remote shell,
> exploit or offensive tooling. See [SECURITY.md](SECURITY.md).

[![CI](https://github.com/your-org/sightline/actions/workflows/ci.yml/badge.svg)](https://github.com/your-org/sightline/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB)
![License](https://img.shields.io/badge/license-MIT-22d3ee)
![Tests](https://img.shields.io/badge/tests-60%20passing-34d399)
![Node](https://img.shields.io/badge/node-not%20required-4ade80)

![Sightline dashboard](docs/screenshots/dashboard.png)

## Why Sightline

Most "AI SOC" demos are a chat box on top of a SIEM. Sightline is built the other
way around: **detection is deterministic and measurable**, and the model only
does the work models are good at — explaining, prioritising and writing.

- **Reproducible.** The same fixture produces the same 48 events, 6 alerts and
  3 incidents on every run.
- **Auditable.** Every stage writes an append-only trace row; every response
  action is recorded with actor, target, result and time.
- **Hostile by default.** Log fields are treated as attacker-controlled input,
  not trusted text.
- **Runs anywhere.** Windows, Linux, macOS or Docker. No Node, no build step,
  no cloud key required.
- **Useful with no model.** The deterministic fallback is a first-class backend,
  not an error page.

## What you get

| Area | Capability |
|---|---|
| Detection | 6 declarative YAML rules across auditd, Cowrie and Sysmon; count, distinct and sequence logic |
| Triage | Correlation by entity and time window; asset enrichment; ATT&CK mapping; severity floor |
| AI | Local Ollama plus OpenAI, Anthropic, Gemini, Groq, OpenRouter, DeepSeek, Mistral, Together, Azure and any OpenAI-compatible endpoint |
| Inventory | MAC-keyed device records, on-prem/remote/VPN connectivity, VLAN and subnet routing, risk score, add/edit/delete |
| Response | Allow-listed containment actions, blocklist, playbooks, per-incident action history |
| Reports | Self-contained dark HTML, Markdown and JSON with SHA-256 integrity, downloadable per incident |
| Assistant | Read-only copilot grounded in incidents, devices, rules and help; refuses to execute actions |
| Help | Searchable operator documentation built into the console |
| Code security | Six audit agents that review the repository start to finish and write a scored report |
| Auth | Passwordless email magic link + 6-digit OTP, hashed single-use tokens, sessions, CSRF guard |
| Operations | Live SSE agent trace, health self-check, provider health, CSV exports, settings |

## Quickstart

### Windows (PowerShell)

```powershell
git clone https://github.com/your-org/sightline.git
cd sightline
.\scripts\bootstrap.ps1     # venv + dependencies + seed
.\scripts\test.ps1          # full test suite
.\scripts\demo.ps1          # seed + triage + console
```

### Linux / macOS

```bash
git clone https://github.com/your-org/sightline.git
cd sightline
./scripts/setup.sh
./scripts/test.sh
./scripts/demo.sh
```

### Docker

```bash
docker compose up --build
# console at http://127.0.0.1:8000
```

Compose keeps passwordless sign-in enabled by default. On a local machine the
sign-in code is available at <http://127.0.0.1:8000/dev/inbox>. For a throwaway
demo you can set `SIGHTLINE_AUTH=off` in the Compose environment.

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

Open <http://127.0.0.1:8000>. The first email that signs in becomes the
workspace admin. With no SMTP configured, the magic link and OTP appear in the
local dev mailbox.

> The demo works with **no model installed**. Triage falls back to deterministic
> rules and every incident records which backend answered. Install
> [Ollama](https://ollama.com), run `ollama pull qwen2.5:3b`, and the router
> switches to LLM narratives automatically — no config change needed.

## Sign in without a password

1. Enter your email on `/login`.
2. Sightline sends a single-use magic link and a 6-digit code.
3. Click the link, or enter the code on the same page.
4. The session is an HttpOnly, SameSite cookie; the first account is admin.

Tokens are stored only as HMAC hashes, expire after 10 minutes and are consumed
on first use. Login attempts are rate limited per email and IP. In development,
`/dev/inbox` shows the latest message; set `SIGHTLINE_DEV_MAILBOX=off` and
configure SMTP for a shared deployment.

## The console

| Page | What it does |
|---|---|
| `/` | Posture overview: incidents, severity mix, device risk, recent trace |
| `/incidents` | Filterable incident queue with severity, status and owner |
| `/incident/{id}` | Attack path, IOCs, timeline, ATT&CK, response actions and report downloads |
| `/devices` | MAC-keyed inventory; filter by status, connectivity and kind |
| `/devices/{id}` | Device profile, routing, linked incidents, isolation state |
| `/response` | Blocklist, playbooks and recent containment activity |
| `/assistant` | Read-only copilot chat with workspace tools |
| `/reports` | Generated incident and audit reports |
| `/security` | Six-agent code-security audit and score |
| `/trace` | Live SSE stream of every agent step |
| `/settings` | Providers, authentication, paths and runtime configuration |
| `/health` | Environment, database, rules and model checks |
| `/help` | Searchable operator guide |

<table>
<tr>
<td><img src="docs/screenshots/incident.png" alt="Incident detail"></td>
<td><img src="docs/screenshots/devices.png" alt="Device inventory"></td>
</tr>
<tr>
<td><img src="docs/screenshots/assistant.png" alt="Security copilot"></td>
<td><img src="docs/screenshots/security.png" alt="Code-security audit"></td>
</tr>
</table>

## How it works

```
fixture / replay / capture
          |
          v
   parsers          auditd text | Cowrie JSON | Sysmon JSON
          |
   normalize        one Event schema, UTC, length-capped
          |
          v
   SQLite (WAL)     events, alerts, incidents, devices, actions
          |
   detector         6 YAML rules: count / distinct / sequence
          |
   correlator       group by entity + time window
          |
   enricher         asset role, process chain, event window
          |
   guard            wrap untrusted fields, scan for injection
          |
   analyst (LLM)    JSON verdict, schema-validated, retries, fallback
          |
   MITRE mapper     allow-listed technique IDs only
          |
   reporter         HTML + Markdown + JSON, integrity hash
          |
          v
   console + SSE trace + downloadable evidence
```

Every stage writes a row to `evidence/trace.jsonl` and the `trace` table. The
**Agent trace** page streams those rows over Server-Sent Events, so you can watch
the pipeline work instead of staring at a spinner.

## Detection rules shipped

| ID | Detection | Severity | ATT&CK |
|---|---|---|---|
| R-001 | SSH brute force (8 failures / 120 s) | high | T1110 |
| R-002 | Successful login after brute force | critical | T1110, T1078 |
| R-003 | Encoded PowerShell | high | T1059.001 |
| R-004 | LOLBin download (certutil / bitsadmin / certreq) | high | T1105 |
| R-005 | Port sweep (15 ports / 120 s) | medium | T1046 |
| R-006 | Web shell written under a web root | critical | T1505.003 |

Rules are declarative in `app/detect/rules.yaml`; adding one does not require a
code change. The engine supports count, distinct and sequence conditions, time
windows, severity floors and ATT&CK hints. See
[docs/configuration.md](docs/configuration.md#writing-a-rule).

## Model routing

The router picks the first reachable backend in `SIGHTLINE_LLM_CHAIN`:

1. **Ollama** — local, no key, no telemetry leaves the host.
2. **Hosted providers** — OpenAI, Anthropic, Gemini, Groq, OpenRouter,
   DeepSeek, Mistral, Together, Azure OpenAI.
3. **Custom** — any OpenAI-compatible endpoint (vLLM, LM Studio, LiteLLM).
4. **Deterministic** — rules-only triage, always available.

```powershell
python -m app.cli providers
python -m app.cli providers --test openai
python -m app.cli run --backend deterministic
```

Provider and model are stored on every incident and shown in each report, so an
evaluation can never confuse a model verdict with a rule verdict. Keys are
redacted from `/api/settings`; the router only sends the fields needed for
triage.

## Device identity and routing

MAC addresses are the stable identity. A device gets a deterministic
`DEV-xxxxxxxx` ID, a vendor from the offline OUI table, and a route derived from
its kind and connectivity:

- servers and network gear on-prem -> management VLAN;
- workstations on-prem -> user VLAN;
- remote/VPN endpoints -> remote-access zone;
- cloud assets -> cloud zone.

The inventory supports add, edit, delete, search, isolation and CSV export.
Incidents link to the device that produced the telemetry, and device risk
updates when incidents are created or resolved.

## Response and reports

Response actions are defensive and allow-listed: isolate/release a host, block
or unblock an indicator, run a contain/recover playbook, assign an owner, add a
note. Every action is audited. **Endpoint isolation is simulated** in this build;
there is no remote command execution.

Each incident can be downloaded as:

- `report.html` — self-contained dark report, print-friendly;
- `report.md` — portable Markdown;
- `report.json` — machine-readable bundle with `integrity_sha256`.

The bundle includes the incident, linked device, attack path, IOCs, event
timeline, ATT&CK mapping, response actions and provenance.

## Code-security audit agents

`/security` (or `python -m app.cli audit`) runs six review agents across the
repository:

| Agent | Focus |
|---|---|
| auth | passwordless flow, sessions, CSRF, cookie and rate-limit controls |
| injection | SQL, template, command and header injection surfaces |
| secrets | committed keys, default credentials, unsafe environment handling |
| dependencies | dependency pinning, known-risky imports, supply-chain hygiene |
| web | security headers, XSS, open redirects, static-file exposure |
| data | path traversal, report integrity, file permissions, retention |

The result is a scored Markdown/JSON report with file and line references. It is
a static review, not a penetration test.

## Security design

Log data is attacker-controlled. The pipeline assumes the attacker knows the
prompt and is trying to manipulate the verdict.

- **Untrusted wrapping.** Fields are sanitised, capped and wrapped in
  `<<UNTRUSTED source=...>> ... <<END UNTRUSTED>>`.
- **Instruction/data separation.** The system prompt forbids following content
  inside untrusted blocks.
- **Output contract.** The analyst must return JSON matching a pydantic schema;
  invalid output is retried, then the deterministic fallback takes over.
- **Canary scan.** Model output is checked for injection markers.
- **Severity floor.** Detection severity is a lower bound; the model can raise
  it, not drop it.
- **ATT&CK allow-list.** Invented technique IDs are dropped.
- **Read-only tools.** The analyst can call four lookups; no shell, network or
  write primitive.
- **XSS-safe UI.** Jinja autoescaping; untrusted text is never rendered as HTML.
- **Auth and CSRF.** Passwordless sessions, HttpOnly/SameSite cookies, CSRF
  header guard for mutating API calls, security headers and a strict CSP.

20 injection payloads are asserted in `tests/test_guard.py`, and
`tests/test_injection.py` proves hostile log content cannot change a verdict.
Full mapping: [docs/security.md](docs/security.md).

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

Copy `.env.example` to `.env`; every value is optional. `SIGHTLINE_*` is
canonical; `SOC_*` names are accepted for older installs.

| Variable | Default | Purpose |
|---|---|---|
| `SIGHTLINE_LLM` | `auto` | `auto`, `deterministic`, or a provider name |
| `SIGHTLINE_LLM_CHAIN` | `ollama,openai,...` | fallback order |
| `SIGHTLINE_OLLAMA_URL` | `http://127.0.0.1:11434` | local endpoint |
| `SIGHTLINE_OLLAMA_MODEL` | `qwen2.5:3b` | local model |
| `SIGHTLINE_OPENAI_API_KEY` | - | enables OpenAI |
| `SIGHTLINE_ANTHROPIC_API_KEY` | - | enables Anthropic |
| `SIGHTLINE_GEMINI_API_KEY` | - | enables Gemini |
| `SIGHTLINE_GROQ_API_KEY` | - | enables Groq |
| `SIGHTLINE_OPENROUTER_API_KEY` | - | enables OpenRouter |
| `SIGHTLINE_DEEPSEEK_API_KEY` | - | enables DeepSeek |
| `SIGHTLINE_MISTRAL_API_KEY` | - | enables Mistral |
| `SIGHTLINE_TOGETHER_API_KEY` | - | enables Together |
| `SIGHTLINE_AZURE_API_KEY` | - | enables Azure OpenAI |
| `SIGHTLINE_CUSTOM_BASE` | - | any OpenAI-compatible endpoint |
| `SIGHTLINE_AUTH` | `on` | passwordless auth; `off` only for isolated demos |
| `SIGHTLINE_DEV_MAILBOX` | on when no SMTP | local sign-in inbox |
| `SIGHTLINE_CORRELATION_WINDOW` | `900` | seconds; alerts further apart split |
| `SIGHTLINE_DB` | `data/sightline.db` | SQLite path |
| `SIGHTLINE_DATA` / `SIGHTLINE_REPORTS` / `SIGHTLINE_EVIDENCE` | repo dirs | storage roots |
| `SIGHTLINE_HOST` / `SIGHTLINE_PORT` | `127.0.0.1` / `8000` | bind address |

Full reference: [docs/configuration.md](docs/configuration.md).

## CLI

```
sightline doctor [--json]        environment checks for a fresh clone
sightline seed                   generate and load the fixture
sightline run [--backend B]      detect + correlate + triage + report
sightline serve [--port 8000]    console
sightline eval                   score against the answer key
sightline audit [--json]         six code-security review agents
sightline providers [--test P]   routing and provider health
sightline reset                  clear the database
```

On Windows without an installed entry point, use
`python -m app.cli <command>`.

## HTTP API

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | status, backend, counts |
| GET | `/api/incidents` | paginated list (`severity`, `status`, `q`) |
| GET | `/api/incidents/{id}` | one incident |
| GET | `/api/devices` | inventory (`q`, `status`, `connectivity`, `kind`) |
| POST | `/api/devices` | enrol a device |
| PATCH | `/api/devices/{id}` | edit a device |
| DELETE | `/api/devices/{id}` | remove a device |
| POST | `/api/devices/{id}/isolate` | isolate or release (simulated) |
| POST | `/api/incidents/{id}/actions` | response action or playbook |
| GET | `/api/blocklist` | current blocks |
| POST | `/api/assistant` | read-only copilot answer |
| POST | `/api/security/audit` | run the audit agents |
| GET | `/api/providers` | provider health and chain |
| POST | `/api/providers/select` | save routing |
| POST | `/api/providers/test` | connectivity check |
| GET | `/api/trace/stream` | SSE live trace |
| GET | `/api/export/incidents.csv` | CSV export |
| GET | `/incident/{id}/report.{html,md,json}` | downloadable report |

Interactive docs: <http://127.0.0.1:8000/docs>. Full reference:
[docs/api.md](docs/api.md).

## Project layout

```
app/
  ingest/     parsers (auditd, cowrie, sysmon) -> normalize -> SQLite
  detect/     engine.py, rules.yaml, answer_key.yaml
  agents/     correlator, enricher, analyst, mitre, reporter, guard, tools, llm
  auth.py     passwordless login, sessions, CSRF
  devices.py  MAC identity, inventory, routing, risk
  incidents.py incident queries and dashboard data
  response.py attack paths, IOCs, playbooks, audited actions
  reporting.py HTML/Markdown/JSON bundles
  assistant.py read-only copilot tools
  audit.py    six code-security agents
  help.py     in-console documentation
  web/        templates, vendored CSS, dependency-free JS
  cli.py      doctor | seed | run | serve | eval | audit | providers | reset
tests/        60 unit, contract, injection, API, auth and product tests
scripts/      bootstrap/setup/test/demo/eval (PowerShell and bash)
docs/         architecture, configuration, API, security, evaluation, demo
evidence/     append-only trace.jsonl
reports/      generated incident and audit reports (git-ignored)
```

## Testing

```bash
python -m pytest              # 60 tests
python -m pytest -k guard     # injection corpus
python -m app.cli eval        # detection quality
python -m app.cli audit       # code-security score
```

CI runs the suite on Ubuntu and Windows, then seeds, runs the pipeline and
evaluates with the deterministic backend. A second job builds the container and
checks its health endpoint, so no model or secret is required.

## Using your own logs

```python
from app.ingest.loader import load_file
print(load_file("data/fixtures/capture.jsonl", reset=True))
```

Supported inputs: auditd text (`type=USER_AUTH ...`), Cowrie JSON lines and
Sysmon JSON/EVTX-exported JSON. Unknown fields are preserved in `raw` and
ignored by detection. See [docs/architecture.md](docs/architecture.md#ingest).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `running scripts is disabled on this system` | `powershell -ExecutionPolicy Bypass -File .\scripts\demo.ps1` |
| `python` not found | Install Python 3.10+ and tick "Add to PATH"; use `py -3` if the launcher exists |
| Port 8000 in use | `python -m app.cli serve --port 8080`, or set `SIGHTLINE_PORT=8080` |
| No sign-in email | Check `/dev/inbox` locally, or configure `SIGHTLINE_SMTP_*` |
| Model never answers | `ollama serve` in another terminal, `ollama pull qwen2.5:3b`; or keep deterministic |
| `permission denied` on data/reports | Point `SIGHTLINE_DATA`, `SIGHTLINE_REPORTS`, `SIGHTLINE_EVIDENCE` at writable paths |
| Empty dashboard after `serve` | Run `python -m app.cli seed` (or press **Run pipeline**) |
| Docker healthy but no model | Expected: Compose defaults to deterministic; see [docs/configuration.md](docs/configuration.md#docker) |

Run `python -m app.cli doctor` first; it names the failing check instead of
raising a traceback.

## Publishing your fork

1. Replace `your-org` in the README badges, `pyproject.toml` URLs and
   `.github/workflows/ci.yml` if needed.
2. `git init && git add -A && git commit -m "Initial commit"`.
3. Push to GitHub; CI runs automatically on push and pull request.
4. Optionally enable GitHub Pages for the docs or link the screenshots.

## Limitations

- One labelled fixture is not a production benchmark. Add your own labelled
  data before trusting the precision/recall numbers.
- SQLite is a single-node store; use one deployment per database.
- Endpoint isolation and blocklist enforcement are simulated. Wire the action
  layer to your EDR/firewall API only after reviewing `app/response.py`.
- Hosted model providers receive log content. Use Ollama or deterministic mode
  when data cannot leave the host.
- Reports contain attacker-controlled text. Open them in a viewer that does not
  execute embedded HTML.
- The code-security audit is a static review, not a penetration test.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first; it covers the test contract, rule authoring, the trace and the security
review checklist.

## License

MIT. See [LICENSE](LICENSE).
