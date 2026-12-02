# Security policy

## Scope

SOC-in-a-Box is a **defensive, read-only analysis tool for controlled labs**.
It ingests telemetry and produces reports. It does not block, scan, exploit or
modify remote systems.

The included attack scenario is generated data. The Kali playbook in `lab/` is
for VMs on a host-only network that you own.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | yes |
| < 0.2 | no |

## Reporting a vulnerability

Do **not** open a public issue for a vulnerability that could expose users.
Report privately through GitHub Security Advisories ("Report a vulnerability")
on the repository, or contact the maintainers listed in `pyproject.toml`.

Please include:

- affected version and component,
- a minimal reproduction (payload, log line, request),
- impact: prompt injection, verdict manipulation, path traversal, XSS, etc.,
- whether the deterministic fallback contains the issue.

You can expect an acknowledgement within 7 days. Please allow time for a fix
before public disclosure.

## Security model

**Trusted:** application code, rule files, the local operator.

**Untrusted:** every field from every log source, model output, report content,
query parameters.

Key controls:

| Risk | Control |
|---|---|
| Prompt injection via logs | sanitise, wrap in `<<UNTRUSTED>>`, pattern scan, canary scan |
| Verdict manipulation | strict JSON schema, severity floor from detection |
| Hallucinated ATT&CK IDs | local allow-list validation |
| Tool abuse | four read-only tools; no shell/HTTP/write |
| Path traversal | resolved report path must stay inside `reports/` |
| XSS in dashboard | Jinja autoescaping; no raw HTML rendering |
| Secret leakage | prompts contain no secrets; `/api/settings` redacts the key |
| Denial of service | field caps, event caps, model timeout, retry limit |

## Known limitations

- **No authentication.** The default bind is `127.0.0.1`. Exposing the dashboard
  without a reverse proxy is not supported.
- **Local model is not a security boundary.** A novel injection that produces a
  schema-valid, plausible verdict can still lower confidence. Provenance and the
  severity floor limit the damage; they do not eliminate it.
- **SQLite is not multi-tenant.** One database per deployment.
- **Reports contain attacker-controlled text.** They are Markdown, not HTML;
  render them in a viewer that does not execute embedded HTML.
- **Hosted model backends send log content off the machine.** Use them only when
  your data policy allows it.

## Hardening checklist for a shared deployment

1. Put the app behind an authenticating reverse proxy with TLS.
2. Bind to `127.0.0.1` or an internal interface, not `0.0.0.0`.
3. Run as a low-privilege user with write access only to `data/`, `reports/`,
   `evidence/`.
4. Keep `.env` out of version control (already in `.gitignore`).
5. Rotate any `OPENAI_API_KEY` used for a demo.
6. Back up the database and trace together; restrict who can edit them.
