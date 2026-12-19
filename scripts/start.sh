#!/usr/bin/env bash
# One-command local start: creates .venv, installs KeyNonce Guard, opens the web UI on :8000.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -x .venv/bin/python ]; then python3 -m venv .venv; fi
.venv/bin/python -m pip install -q -e .
echo "KeyNonce Guard: http://127.0.0.1:${PORT:-8000}"
exec .venv/bin/python -m keynonce_guard.cli serve --port "${PORT:-8000}"
