#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INCIDENT_DIR="${W4_INCIDENT_DIR:-/tmp/w4-excytin/data_anonymized/incidents/incident_38}"
SCENARIO="${W4_SCENARIO:-$ROOT/scenarios/w4_excytin_38/scenario.json}"

cd "$ROOT"
if [[ ! -f "$SCENARIO" ]]; then
  if [[ ! -d "$INCIDENT_DIR" ]]; then
    printf 'missing ExCyTIn sample: %s\n' "$INCIDENT_DIR" >&2
    printf 'set W4_INCIDENT_DIR or W4_SCENARIO\n' >&2
    exit 1
  fi
  python3 -m adapters.excytin \
    --incident-dir "$INCIDENT_DIR" \
    --out "$SCENARIO"
fi

exec python3 -m app_bare.scenario_runner --scenario "$SCENARIO" "$@"
