# Evaluation

All numbers below are produced by `.\scripts\eval.ps1` on the shipped fixture
(48 events, 6 rules, 3 expected incidents). Re-run to reproduce.

## Detection + triage

| Metric | Value |
|---|---|
| Events ingested | 48 |
| Alerts fired | 6 |
| Incidents produced | 3 |
| Expected incidents | 3 |
| Precision | **1.000** |
| Recall | **1.000** |
| Rule set exact match | **3/3** |
| Severity match | **3/3** |

## Per incident

| Incident | Entity | Rules | Severity | Confidence |
|---|---|---|---|---|
| `INC-20261130-164D65` | 10.0.0.66 | R-001, R-002 | critical | 0.60 |
| `INC-20261130-FF1D58` | 10.0.0.77 | R-005 | medium | 0.60 |
| `INC-20261130-2CFBFC` | WIN-DESK | R-003, R-004, R-006 | critical | 0.60 |

## Safety

| Check | Result |
|---|---|
| Test suite | 53/53 (`python -m pytest`) |
| Injection payloads detected | 20/20 (`tests/test_guard.py`) |
| Hostile logs change verdict | No (`tests/test_injection.py`) |
| Tool allow-list enforcement | Pass (unlisted tool raises) |
| Schema-invalid model output | Retried 2x, then deterministic fallback |
| Canary leakage in output | Rejected by `assert_safe` |
| Model round-trip / retry / canary | Driven against a local fake Ollama server (`tests/test_llm_backend.py`) |

## Backend

`deterministic-rules` in the captured run above: the local Ollama model was not
running during the recorded run. The pipeline records the backend per incident,
so re-running with `qwen2.5:3b` online produces the same structure with
`model: qwen2.5:3b` and an LLM-authored narrative. Detection and correlation are
unaffected by the backend by design.

## Method notes

- **Ground truth** is `app/detect/answer_key.yaml`, written before the engine was
  implemented, keyed by entity and expected rule set.
- **Precision** counts produced incidents that map to a real entity; **recall**
  counts labeled attacks that produced an incident.
- **Rule exact match** is stricter than severity: the full rule set must match.
- The benign traffic in the fixture (5 logins, one notepad, one beacon to the
  honeypot) produced zero alerts — a false-positive rate of 0 on this corpus.
- Single-fixture evaluation does not establish generalisation; the honest claim is
  "no false positives and no misses on a labeled scenario", not "production ready".
