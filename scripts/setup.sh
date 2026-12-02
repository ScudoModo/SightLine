#!/usr/bin/env bash
# Create the virtualenv, install dependencies, seed the fixture.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="${PYTHON:-python3}"
if ! command -v "$PY" >/dev/null 2>&1; then
  PY=python
fi
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "Python 3.10+ is required. Install it and re-run." >&2
  exit 1
fi

if ! "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
  echo "Python $("$PY" --version 2>&1) found, but 3.10+ is required." >&2
  exit 1
fi

if [ ! -x ".venv/bin/python" ]; then
  echo "Creating virtualenv with $("$PY" --version 2>&1)"
  "$PY" -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip --quiet
.venv/bin/python -m pip install -r requirements.txt --quiet
.venv/bin/python -m app.cli doctor --allow-fallback
.venv/bin/python -m app.cli seed

echo
echo "Ready."
echo "  ./scripts/demo.sh    full demo + dashboard"
echo "  ./scripts/test.sh    test suite"
echo "  ./scripts/eval.sh    score against the answer key"
