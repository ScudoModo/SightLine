# Five-minute demo

This walkthrough uses the shipped fixture. No model, cloud key or Docker is
required.

## 1. Start

```powershell
.\scripts\demo.ps1
```

The script seeds the fixture, runs detection and triage, and starts the console
at <http://127.0.0.1:8000>.

## 2. Sign in

![Sign in](screenshots/login.png)

Enter any email. Without SMTP, open <http://127.0.0.1:8000/dev/inbox> and use the
6-digit code or the magic link. The first account becomes the workspace admin.

## 3. Dashboard

![Dashboard](screenshots/dashboard.png)

Point out the incident count, severity mix, device risk and the latest trace
rows. The page is server-rendered; there is no loading spinner for the core
data.

## 4. Incident

Open the critical `WIN-DESK` incident.

![Incident](screenshots/incident.png)

Walk through:

- the attack path from execution to persistence;
- the ATT&CK table and IOCs;
- the event timeline;
- the response actions and report downloads.

Run **Contain**. The incident moves to `contained`, the host is marked isolated
and the action appears in the history. Endpoint containment is simulated; the
audit record is real.

## 5. Devices

![Devices](screenshots/devices.png)

Filter by `remote` or `cloud`. Open a device to see its MAC, vendor, route, risk
and linked incidents. Add a device with the **Enrol device** button; the MAC is
the stable key.

## 6. Assistant

![Assistant](screenshots/assistant.png)

Ask:

```
show critical incidents
which devices are remote?
explain R-002
what should I do next for WIN-DESK?
```

The assistant uses read-only workspace tools. Ask it to isolate a host and it
will refuse, pointing to the incident action instead.

## 7. Code-security audit

![Audit](screenshots/security.png)

Open `/security` and run the audit. Six agents review authentication, injection
surfaces, secrets, dependencies, web controls and data handling. The score and
findings are written to `reports/security-audit.md` and `.json`.

## 8. Trace and reports

![Trace](screenshots/trace.png)

Open `/trace` to watch the SSE stream during a run. Open `/reports` to download
the incident HTML, Markdown and JSON bundles. The JSON bundle includes an
`integrity_sha256` value.

## 9. Settings

![Settings](screenshots/settings.png)

Show the provider chain, test a provider, and point out that keys are never
returned to the browser. With no model configured, the chain falls back to
`deterministic-rules`.

## Reset between demos

```bash
python -m app.cli reset
python -m app.cli seed
python -m app.cli run
```

Or press **Run pipeline** in the console after seeding.
