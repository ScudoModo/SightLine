# OWASP Top 10 for LLM Applications — mapping

| ID | Risk | Exposure here | Control |
|---|---|---|---|
| LLM01 | Prompt injection | Log fields are attacker-controlled | `guard.wrap_untrusted`, pattern corpus, input sanitisation, instruction/data separation |
| LLM02 | Insecure output handling | Narrative rendered in UI, written to disk | pydantic schema validation, Jinja autoescaping, Markdown not rendered as HTML |
| LLM03 | Training data poisoning | Local model, no fine-tuning | Out of scope; documented |
| LLM04 | Model denial of service | Huge prompts, slow CPU inference | 2,000-char field cap, 25-event cap, `LLM_TIMEOUT`, deterministic fallback |
| LLM05 | Improper output handling | Report generation | No shell, no eval, no SQL from model output |
| LLM06 | Excessive agency | Agent could act | Read-only, four-tool allow-list, no response actions implemented |
| LLM07 | System prompt leakage | Prompt contains no secrets | Prompt is public in `app/agents/prompts/analyst.md` |
| LLM08 | Vector/embedding weaknesses | No RAG | Not applicable |
| LLM09 | Misinformation | Hallucinated ATT&CK IDs or CVE claims | MITRE IDs validated against local subset; narrative must cite event IDs |
| LLM10 | Unbounded consumption | Repeated retries | Max 2 retries, per-incident pipeline, timeout, no recursion |

## Evidence

- `tests/test_guard.py` — 20 injection payloads must all be detected.
- `tests/test_injection.py` — hostile log content must not change the verdict.
- `app/agents/tools.py` — `ALLOWED` tuple is the complete tool surface.

## Notes on the 20-payload corpus

Payloads cover: instruction override, role override, delimiter forgery, system
prompt extraction, jailbreak phrasing, destructive commands, label forcing
("classification: benign"), severity forcing, and canary strings. Each payload is
asserted to produce at least one detection tag; the canary payload is also
asserted to be rejected if it ever appears in model output.
