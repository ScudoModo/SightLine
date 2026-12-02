## Summary

What does this change and why?

## Type

- [ ] Detection rule / engine
- [ ] Agent / prompt / guardrail
- [ ] UI / API
- [ ] Ingest / parser
- [ ] Docs / packaging
- [ ] Bug fix

## Verification

```text
python -m pytest          -> ...
python -m app.cli eval    -> precision ... recall ... rules ...
```

## Security impact

- [ ] No change to what untrusted input reaches the model
- [ ] No change to the tool surface
- [ ] Guard/prompt changed and a regression test was added

If any box above is unchecked, explain the boundary and the test that proves it.

## Checklist

- [ ] Tests added or updated
- [ ] Docs updated
- [ ] No secrets, real telemetry or generated reports committed
- [ ] Works with `SOC_LLM=deterministic` (no model required)
