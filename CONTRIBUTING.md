# Contributing

Thanks for taking a look. This project values **reproducibility and honest
claims** over feature count: a small, tested console beats a broad, unverified
one.

## Development setup

```bash
git clone https://github.com/your-org/sightline.git
cd sightline
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest
```

No model, Node, Docker or cloud key is required. The test suite forces the
deterministic backend and disables auth through `tests/conftest.py`.

## Before opening a PR

```bash
python -m pytest                 # must stay green
python -m app.cli eval           # precision/recall must not regress
python -m app.cli audit          # code-security score
python -m app.cli doctor         # environment sanity
```

If you change detection logic, add or update a test in `tests/test_engine.py`
and keep the answer key independent: do not derive expected results from the
engine.

If you change the agent, guard or provider layer, add a test that proves the
failure mode is handled (invalid JSON, timeout, canary, injected instruction,
missing key).

## Adding a detection rule

1. Add the rule to `app/detect/rules.yaml`.
2. Add a fixture event to `app/seed.py` only if the existing log set cannot
   exercise it.
3. Update `app/detect/answer_key.yaml` only for a genuinely new labelled
   incident, never to make a test pass.
4. Run `python -m app.cli eval` and include the numbers in the PR.

## Adding a parser

- Implement `parse_<source>(line: str) -> dict` in `app/ingest/parsers.py`.
- Emit the same field names as the existing parsers (`ts`, `host`, `kind`, ...).
- Add unit tests for timestamps, malformed lines and missing fields.
- Update `docs/architecture.md#ingest`.

## Adding a model provider

- Add the provider spec in `app/config.py` (`label`, `kind`, `base`, `model`,
  `key_env`, `hint`).
- Add an adapter in `app/agents/llm.py` if the protocol is not OpenAI-compatible.
- Include both `SIGHTLINE_*` and legacy environment names where applicable.
- Add a test with a local fake server, following `tests/test_llm_backend.py`.
- Never put secrets in prompts or trace payloads.

## Security-sensitive changes

Auth, guard, tool, response and prompt changes need a note in the PR explaining:

- what untrusted input can reach the model or the action layer;
- what the model or action can do with it;
- which test proves the boundary holds.

The 20-payload corpus in `tests/test_guard.py` is a floor, not a ceiling; add
payloads when you find a gap.

## Style

- Python 3.10+, type hints on public functions, `from __future__ import annotations`.
- No new runtime dependency without a strong reason; the install stays small.
- Keep the UI dependency-free (one CSS file, one JS file, no CDN, no build step).
- Prefer clear names to comments; comment only non-obvious trade-offs.
- Keep `SIGHTLINE_*` as the canonical environment prefix.

## Evidence trace

Agents write to `evidence/trace.jsonl`. If you extend the pipeline, add a trace
row for any new stage so the console remains a complete account of what
happened. Use `python -m app.trace log ...` for build-time records.

## Reporting bugs

Use the issue template and include:

- OS and Python version (`python -m app.cli doctor --json`),
- backend (`deterministic`, `ollama`, or a provider name),
- the command that failed and the full traceback,
- whether the database was seeded from the fixture or real logs.

Never paste real credentials, API keys or production telemetry into an issue.

## License

By contributing you agree that your contribution is licensed under the MIT
License.
