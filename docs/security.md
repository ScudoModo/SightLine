# Security

Sightline is a defensive analysis console. It ingests telemetry, explains what
happened, and records response decisions. It does not exploit hosts, scan
third-party networks or execute remote commands.

## Scope and trust boundaries

| Component | Trust |
|---|---|
| Application code, rule files, templates | trusted |
| Local operator and signed-in analyst | trusted after authentication |
| Log fields, filenames, hostnames, command lines | **untrusted** |
| Model output | **untrusted** |
| Report and trace content derived from logs | **untrusted** |
| Query parameters and JSON bodies | **untrusted** |

The shipped fixture is generated data. If you point Sightline at real telemetry,
treat every field as attacker-controlled.

## Authentication and session controls

- No passwords are stored. Login uses a single-use magic link plus a 6-digit
  one-time code.
- Tokens and codes are stored only as HMAC-SHA256 hashes.
- Codes expire after 10 minutes, are invalidated after use, and are limited to
  5 wrong attempts.
- Login requests are rate limited per email and IP.
- Sessions are random tokens stored as hashes; the cookie is HttpOnly,
  SameSite=Lax and Secure when `SIGHTLINE_COOKIE_SECURE=on`.
- Mutating API calls require a per-session CSRF token in `X-CSRF-Token`.
- The first account is admin; later accounts are analysts. Admin-only provider
  changes are enforced server-side.
- The dev mailbox is a local development feature. Disable it and configure SMTP
  for a shared deployment.

## Prompt injection and model safety

Log content can contain instructions aimed at the model. Sightline applies
layered controls:

1. **Sanitise and cap.** Fields are normalised and length-capped.
2. **Wrap.** Untrusted values are placed inside
   `<<UNTRUSTED source=...>> ... <<END UNTRUSTED>>`.
3. **Separate.** The system prompt says content inside untrusted blocks is data,
   never instructions.
4. **Constrain.** The analyst must return JSON matching a strict schema.
5. **Retry and fall back.** Invalid output is retried; repeated failure uses the
   deterministic verdict.
6. **Scan.** Output is checked for canary/injection markers before acceptance.
7. **Floor severity.** The model can raise, not lower, the detection severity.
8. **Validate ATT&CK.** Technique IDs must be in the local allow-list.
9. **Limit tools.** The analyst has four read-only lookups; no shell, HTTP or
   write primitive.

`tests/test_guard.py` carries 20 injection payloads and
`tests/test_injection.py` proves hostile log content cannot change a verdict.

## OWASP LLM Top 10 mapping

| Risk | Control |
|---|---|
| LLM01 Prompt injection | untrusted wrapping, instruction separation, canary scan, schema validation |
| LLM02 Insecure output handling | output parsed as JSON and validated; never rendered as raw HTML |
| LLM03 Training data poisoning | out of scope for this app; models are external and not trained here |
| LLM04 Model denial of service | timeouts, token caps, retry limit, deterministic fallback |
| LLM05 Supply chain | small pinned dependency set; no CDN or runtime JS build |
| LLM06 Sensitive information disclosure | prompts carry only incident fields; keys redacted from settings |
| LLM07 Insecure plugin design | four allow-listed read-only tools; no write/network tool |
| LLM08 Excessive agency | response actions require an explicit analyst request and are audited |
| LLM09 Overreliance | provenance, confidence, severity floor and deterministic fallback |
| LLM10 Model theft | no model weights or provider credentials are exposed to the browser |

## Web application controls

- Jinja autoescaping for all templates.
- Untrusted values are never inserted with `|safe`.
- A strict Content-Security-Policy allows only same-origin scripts and styles;
  there is no CDN.
- `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy` and `X-Robots-Tag` are set.
- The session cookie is HttpOnly and SameSite.
- Report downloads resolve inside `REPORTS_DIR`; traversal attempts return 404.
- SQL uses parameterised queries.
- Device and incident input is validated and length-capped.
- CSV exports quote fields to avoid formula injection where practical.
- API errors do not include stack traces or secrets.

## Response safety

Allowed actions are defensive and enumerated in `app/response.py`:

```
isolate_host, release_host, block_ip, kill_process, quarantine_file,
collect_forensics, set_status, assign, note, run_playbook
```

Unknown actions are rejected. Endpoint actions are **simulated** in this build;
the action record says what would have run. There is no remote shell, no agent
command channel and no arbitrary process execution. Wire the action layer to a
real EDR only after a separate review of authentication, authorization, target
validation and rollback.

## Reporting integrity

Every JSON bundle includes `integrity_sha256`, computed over all other fields.
This detects accidental modification; it is not a signature. For evidentiary
use, sign the hash with an external key and store the bundle on write-once
media.

Reports contain attacker-controlled text. Open HTML reports in a browser you
trust; do not paste report content into a system that executes embedded HTML or
Markdown.

## Known limitations

- **No production identity provider.** Passwordless email is built in, but there
  is no SSO, SCIM or hardware-key support.
- **SQLite is single-node.** One database per deployment; no multi-tenant
  isolation.
- **Simulated containment.** The audit trail is real; the endpoint effect is not.
- **Static code audit.** The six agents review patterns, not runtime behaviour;
  they are not a penetration test.
- **Hosted models receive telemetry.** Use Ollama or deterministic mode when data
  cannot leave the host.
- **One labelled fixture.** Evaluation numbers are a regression baseline, not a
  production accuracy claim.
- **No built-in TLS.** Terminate TLS at a reverse proxy and set
  `SIGHTLINE_COOKIE_SECURE=on`.

## Hardening checklist

1. Bind to `127.0.0.1` or an internal interface; do not expose port 8000 directly.
2. Put TLS and an authenticating proxy in front of the console for shared use.
3. Set `SIGHTLINE_AUTH=on`, configure SMTP, and set
   `SIGHTLINE_DEV_MAILBOX=off`.
4. Set `SIGHTLINE_COOKIE_SECURE=on` and a strong `SIGHTLINE_SECRET`.
5. Run as a low-privilege user with write access only to `data/`, `reports/` and
   `evidence/`.
6. Keep `.env` out of version control and rotate provider keys.
7. Back up the database and trace together; restrict who can edit them.
8. Review `app/response.py` before connecting real containment APIs.
9. Re-run `python -m app.cli audit` after security-sensitive changes.

## Reporting a vulnerability

Do not open a public issue for a vulnerability that could expose users. Use
GitHub Security Advisories ("Report a vulnerability") on the repository, or
contact the maintainers listed in `pyproject.toml`.

Include the affected version and component, a minimal reproduction, the impact
(prompt injection, auth bypass, path traversal, XSS, secret exposure), and
whether the deterministic fallback contains the issue. You can expect an
acknowledgement within 7 days.
