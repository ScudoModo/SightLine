---
name: Bug report
about: Something does not work on your machine
title: "[bug] "
labels: bug
---

## What happened

A clear description of the failure.

## Reproduction

```bash
# exact commands
```

## Expected

What you expected instead.

## Environment

Output of:

```bash
python -m app.cli doctor --json
```

Also:

- OS:
- Python version:
- Backend (`deterministic`, `ollama`, `openai`):
- Install method (scripts, manual venv, Docker):

## Logs

Paste the traceback or the relevant server output. Remove credentials, API keys
and real telemetry.

## Did the deterministic fallback contain it?

- [ ] yes, it only happens with a model backend
- [ ] no, it fails with `SOC_LLM=deterministic` too
- [ ] not sure
