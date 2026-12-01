# Threat model

## Scope

The system ingests security telemetry and produces incident reports. It does not
take response actions.

## Assets

| Asset | Why it matters |
|---|---|
| Collected telemetry | Contains attacker-controlled strings |
| Incident verdicts | Wrong triage delays or invents response |
| API keys / model endpoint | Not present by default (local model) |
| `evidence/trace.jsonl` | Integrity of the audit trail |
| Reports in `reports/` | Shared with stakeholders |

## Actors

| Actor | Capability |
|---|---|
| Remote attacker | Controls hostnames, command lines, user agents, file paths in the logs |
| Malicious insider | Can write to log sources |
| Curious student | Runs the demo, may try to break it |

## Trust boundaries

1. **Log source → parser.** Everything past this line is untrusted data.
2. **Parser → database.** Normalised, typed, length-capped.
3. **Database → LLM prompt.** Sanitised and delimited per field.
4. **LLM → schema validator.** Output must match `AnalystVerdict`.
5. **Agent → tools.** Allow-listed, read-only.
6. **App → browser.** Jinja autoescaping; the dashboard renders no raw HTML from logs.

## Primary threats

| Threat | Vector | Mitigation |
|---|---|---|
| Prompt injection | Command line or path containing instructions | `guard.py` wrapping + pattern detection + output canary scan |
| Verdict manipulation | Log text asserting "severity: low" | Instructions forbid it; schema constrains severity; detector severity floor applied |
| Hallucinated technique | Model invents a T-ID | IDs validated against a local ATT&CK subset |
| Tool abuse | Model asks for shell access | Four-tool allow-list, no network or write primitives |
| Log flooding | Huge fields to exhaust context | 2,000-char cap per field, 25-event cap per prompt |
| Report XSS | Attacker-controlled text rendered in UI | Jinja autoescape, Markdown never rendered as HTML |
| Evidence tampering | Editing `trace.jsonl` | Append-only writes, sequence numbers, git history |

## Residual risk

A sufficiently novel injection that produces a *valid* JSON verdict with a
plausible narrative can still lower confidence. Mitigations: the detector's
severity floor, per-incident provenance, and the injection corpus in CI. This is
documented rather than claimed as solved.
