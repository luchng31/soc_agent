#!/usr/bin/env bash
# Local development suite: SQLite only, no Docker/PostgreSQL/real LLM.
# Runs every test file; PostgreSQL integration tests self-skip without SOC_DB_URL.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-.venv/bin/python}"

"$PY" -m compileall -q app_w6 app_bare tests
"$PY" scripts/check_enums.py >/dev/null
"$PY" -m unittest discover -s tests -q

echo "local tests OK (full stack: run scripts/test_full.sh on the test machine)"
