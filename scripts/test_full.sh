#!/usr/bin/env bash
# Test-machine acceptance: full suite. PostgreSQL integration needs SOC_DB_URL;
# Compose smoke and real-LLM runs are separate steps.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-.venv/bin/python}"

"$PY" -m compileall -q app_w6 app_bare tests
"$PY" scripts/check_enums.py
"$PY" -m unittest discover -s tests -q

echo "full suite OK (set SOC_DB_URL for PG integration; run Compose smoke separately)"
