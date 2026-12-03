# Security policy

## Scope

Sightline is a **defensive, read-only analysis console**. It ingests telemetry,
correlates incidents, produces reports and records response decisions. Endpoint
containment is simulated; there is no remote shell, exploit or offensive
capability.

The shipped scenario is generated data. Do not point the demo at systems you do
not own or have permission to monitor.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |
| < 1.0 | no |

## Reporting a vulnerability

Do **not** open a public issue for a vulnerability that could expose users.
Report privately through GitHub Security Advisories ("Report a vulnerability")
on the repository, or contact the maintainers listed in `pyproject.toml`.

Please include:

- affected version and component;
- a minimal reproduction (payload, log line, request);
- impact: prompt injection, auth bypass, verdict manipulation, path traversal,
  XSS, secret exposure, denial of service;
- whether the deterministic fallback contains the issue.

You can expect an acknowledgement within 7 days. Please allow time for a fix
before public disclosure.

## Security model

**Trusted:** application code, rule files, the local operator, signed-in
analysts.

**Untrusted:** every field from every log source, model output, report content,
query parameters and JSON bodies.

Key controls:

| Risk | Control |
|---|---|
| Prompt injection via logs | sanitise, wrap in `<<UNTRUSTED>>`, pattern scan, canary scan |
| Verdict manipulation | strict JSON schema, severity floor from detection |
| Hallucinated ATT&CK IDs | local allow-list validation |
| Tool abuse | four read-only tools; no shell/HTTP/write |
| Unauthorized access | passwordless auth, hashed single-use tokens, sessions, rate limits |
| CSRF | per-session token required on mutating API calls |
| Session theft | HttpOnly, SameSite cookie; Secure when configured |
| Path traversal | resolved report path must stay inside `reports/` |
| XSS in console | Jinja autoescaping, strict CSP, no raw HTML rendering |
| Secret leakage | keys redacted from `/api/settings`; `.env` is owner-only |
| Denial of service | field caps, event caps, model timeout, retry limit |

Full detail and the OWASP LLM mapping: [docs/security.md](docs/security.md).

## Known limitations

- **No SSO or hardware-key support.** Passwordless email is built in; there is
  no SAML/OIDC/SCIM integration.
- **SQLite is not multi-tenant.** One database per deployment.
- **Endpoint containment is simulated.** The audit trail is real; the effect on a
  host is not.
- **Reports contain attacker-controlled text.** Open them in a viewer that does
  not execute embedded HTML.
- **Hosted model backends send log content off the machine.** Use Ollama or
  deterministic mode when your data policy requires it.
- **No built-in TLS.** Terminate TLS at a reverse proxy and set
  `SIGHTLINE_COOKIE_SECURE=on`.

## Hardening checklist for a shared deployment

1. Put the app behind an authenticating reverse proxy with TLS.
2. Bind to `127.0.0.1` or an internal interface, not `0.0.0.0`.
3. Set `SIGHTLINE_AUTH=on`, configure SMTP and set
   `SIGHTLINE_DEV_MAILBOX=off`.
4. Set a strong `SIGHTLINE_SECRET` and `SIGHTLINE_COOKIE_SECURE=on`.
5. Run as a low-privilege user with write access only to `data/`, `reports/`,
   `evidence/`.
6. Keep `.env` out of version control (already in `.gitignore`).
7. Rotate any provider API key used for a demo.
8. Back up the database and trace together; restrict who can edit them.
9. Re-run `python -m app.cli audit` after security-sensitive changes.
