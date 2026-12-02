# Sprint 4: portability, design and options

Date: 2026-12-01
Focus: make the project clone-and-run on someone else's machine, then raise the
quality of the demo UI.

## Delivered

| Area | Change | Verification |
|---|---|---|
| Packaging | `pyproject.toml`, console entry point, package data | `import app` from repo root; editable install path documented |
| Platforms | bash + PowerShell scripts, `Makefile`, Dockerfile, Compose | Windows scripts executed; Dockerfile reviewed, CI builds it |
| Bootstrap | version check for Python 3.10+, `doctor` before seed | `scripts\bootstrap.ps1` path check |
| CI | Ubuntu + Windows matrix, seed/run/eval steps, Docker build job | workflow YAML |
| Self-check | `socbox doctor [--json]`, `/health` page | `tests/test_cli.py`, API test |
| Options | backend selector, pagination, severity filter, search, CSV export | `tests/test_api.py` |
| Design | new palette, KPI cards, incident cards, severity bar, responsive | screenshots in `docs/screenshots/` |
| Docs | README, architecture, configuration, API, contributing, security, changelog | links checked manually |

## Numbers

```
53 tests collected
53 passed
precision 1.0 · recall 1.0 · rules 3/3 · severity 3/3
48 events -> 6 alerts -> 3 incidents
```

## Decisions

- **No Node.** A second toolchain would make "clone and run" worse; Jinja + one
  CSS file keeps the install to Python only.
- **Vendored CSS.** A CDN is a single point of failure in a classroom or an
  air-gapped lab; the stylesheet ships in the repo.
- **Object-shaped list API.** `/api/incidents` returns `{total, items}` so
  pagination is explicit and clients do not need a second header.
- **Doctor as a first-class command.** Most "does not run" reports are an
  environment problem; the command names the failing check instead of raising a
  traceback.

## Known gaps

- Docker image is built in CI but not run end-to-end in this session.
- macOS was not executed here; the bash scripts are POSIX and the Python code has
  no OS-specific branches outside `scripts/`.
- No auth, by design for localhost. Documented in SECURITY.md.
