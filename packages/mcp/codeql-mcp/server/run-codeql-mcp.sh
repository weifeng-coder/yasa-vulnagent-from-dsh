#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${CODEQL_MCP_PYTHON:-}" && -x "$CODEQL_MCP_PYTHON" ]]; then
  PY_BIN="$CODEQL_MCP_PYTHON"
elif [[ -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
  PY_BIN="$SCRIPT_DIR/.venv/bin/python"
elif [[ -x "/home/feng/YASA/cve-validationkit/.venv/bin/python" ]]; then
  PY_BIN="/home/feng/YASA/cve-validationkit/.venv/bin/python"
else
  PY_BIN="python3"
fi

exec "$PY_BIN" "$SCRIPT_DIR/server.py"
