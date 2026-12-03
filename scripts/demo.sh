#!/usr/bin/env bash
# Seed, triage, then serve the Sightline console.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -x ".venv/bin/python" ]; then
  "$ROOT/scripts/setup.sh"
fi

PORT="${SIGHTLINE_PORT:-${PORT:-8000}}"
URL="http://127.0.0.1:$PORT"

echo "== seeding fixture =="
.venv/bin/python -m app.cli seed

echo "== running detection + triage =="
.venv/bin/python -m app.cli run

echo "== serving $URL =="
if command -v xdg-open >/dev/null 2>&1; then
  (sleep 2; xdg-open "$URL" >/dev/null 2>&1) &
elif command -v open >/dev/null 2>&1; then
  (sleep 2; open "$URL" >/dev/null 2>&1) &
fi

exec .venv/bin/python -m app.cli serve --port "$PORT"
