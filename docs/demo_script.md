# Demo script (5 minutes)

## Before the room

```powershell
.\scripts\bootstrap.ps1
.\scripts\demo.ps1
```

Dashboard opens at http://127.0.0.1:8000.

## 1. The setup (45 s)

"This is a mini SOC. Six detection rules watch three log sources. When something
fires, an agent correlates, triages, maps to MITRE and writes the report. The
whole thing runs on this laptop — no cloud, no API key."

Open **Health** → show `backend: ollama` and the loaded model. If it says
`deterministic`, be explicit: "the model isn't running, so triage falls back to
rules — the pipeline still works, and every incident records which backend
answered."

## 2. The attack (60 s)

```powershell
.\.venv\Scripts\python.exe -m app.cli seed
```

"There are 48 events: ten failed SSH logins, a successful login 69 seconds later,
a 25-port sweep against the honeypot, encoded PowerShell on the web server, a
certutil download, and a web shell written into `C:\inetpub\wwwroot`."

Show `data/fixtures/events.jsonl` — point out the three formats.

## 3. Detection (45 s)

```powershell
.\.venv\Scripts\python.exe -m app.cli run
```

Six alerts collapse into three incidents: `10.0.0.66` (credential attack),
`10.0.0.77` (scan), `WIN-DESK` (intrusion chain).

## 4. Triage (90 s)

Open the incident. Walk the narrative, timeline, ATT&CK table, recommendations.
Point at **Analyst backend** — it names the model.

Open **Agent trace** — the detector, correlator, analyst and reporter steps in
order, with artifact ids.

## 5. The security argument (60 s)

Open `app/agents/prompts/analyst.md` and `app/agents/guard.py`.

"Every log line is attacker-controlled. We wrap it, cap it, forbid following it,
force a JSON schema, and scan the answer for canaries. The agent can call four
read-only tools — there is no shell for it to reach."

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_guard.py tests/test_injection.py -q
```

## 6. Numbers (20 s)

```powershell
.\scripts\eval.ps1
```

Precision 1.0, recall 1.0, rule sets exact on 3/3 incidents.

## Likely questions

- **"Why not just use a SIEM?"** — This is the triage layer above one; rules are
  deliberately simple so the agent's contribution is measurable.
- **"What if the model lies?"** — Schema validation, ATT&CK allow-list, event-id
  citations, provenance line, and a severity floor from detection.
- **"Cost?"** — Zero: local model, CPU inference.
