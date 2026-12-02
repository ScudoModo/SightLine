#!/usr/bin/env bash
# Run the test suite.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -x ".venv/bin/python" ]; then
  echo "Run scripts/setup.sh first." >&2
  exit 1
fi

.venv/bin/python -m pytest "$@"
