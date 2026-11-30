#!/usr/bin/env bash
# Stage-0 WAF pipeline validation (WAF log -> alert -> case -> audit).
#
# Boots a throw-away bare server on a free loopback port, pushes the WAF
# adapter fixture through the live API, then proves:
#   (a) each attack alert creates exactly one case with its alert attached
#   (b) re-pushing identical alerts is idempotent (same case ids, no growth)
#   (c) every case's audit hash chain verifies via /audit/verify
#   (d) malformed input fails fast with a line-numbered error and no push
#
# Run from the repository root:
#   bash scripts/stage0_waf_check.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TMP="$(mktemp -d)"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

pass() {
  echo "PASS: $*"
}

PORT="$(python3 - <<'PY'
import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
)"
BASE="http://127.0.0.1:${PORT}"

SOC_DB_PATH="$TMP/soc.db" python3 app_bare/server.py --host 127.0.0.1 --port "$PORT" \
  >"$TMP/server.log" 2>&1 &
SERVER_PID=$!

ready=0
for _ in $(seq 1 200); do
  if curl -fsS "$BASE/healthz" >/dev/null 2>&1; then
    ready=1
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    cat "$TMP/server.log" >&2 || true
    fail "bare server exited before /healthz became ready"
  fi
  sleep 0.1
done
if [[ "$ready" != "1" ]]; then
  cat "$TMP/server.log" >&2 || true
  fail "bare server did not become ready at $BASE/healthz"
fi
pass "temp bare server ready at $BASE (db=$TMP/soc.db)"

TOKEN="$(python3 -c 'from app_bare.auth import ANALYST_TOKEN; print(ANALYST_TOKEN)')"
AUTH=(-H "Authorization: Bearer ${TOKEN}")

# --out proves deterministic conversion; --push is the required live path.
python3 -m adapters.waf \
  --in adapters/fixtures/waf_sample.jsonl \
  --out "$TMP/alerts.jsonl"
python3 -m adapters.waf \
  --in adapters/fixtures/waf_sample.jsonl \
  --push "$BASE" --token "$TOKEN" >"$TMP/push1.txt"

python3 - "$TMP/alerts.jsonl" "$TMP/push1.txt" "$TMP/attack_cases.txt" "$TMP/all_cases.txt" <<'PY'
import json
import sys
from pathlib import Path

alerts = [json.loads(line) for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if line.strip()]
case_ids = [line.strip() for line in Path(sys.argv[2]).read_text(encoding="utf-8").splitlines() if line.strip()]

assert len(alerts) == 6, len(alerts)
assert len(case_ids) == len(alerts), (len(case_ids), len(alerts))

by_key: dict[str, set[str]] = {}
for alert, case_id in zip(alerts, case_ids):
    by_key.setdefault(alert["dedup_key"], set()).add(case_id)
assert len(by_key) == 5, by_key
assert all(len(ids) == 1 for ids in by_key.values()), by_key
assert alerts[0]["dedup_key"] == alerts[4]["dedup_key"], "duplicate line lost its dedup proof"

attack_keys = {
    alert["dedup_key"]
    for alert in alerts
    if alert["severity"] in {"high", "critical", "medium"}
}
attack_cases = sorted({next(iter(by_key[key])) for key in attack_keys})
all_cases = sorted({case_id for ids in by_key.values() for case_id in ids})
assert len(attack_keys) == 2, attack_keys
assert len(attack_cases) == 2, attack_cases
assert len(all_cases) == 5, all_cases

Path(sys.argv[3]).write_text("\n".join(attack_cases) + "\n", encoding="utf-8")
Path(sys.argv[4]).write_text("\n".join(all_cases) + "\n", encoding="utf-8")
print(
    f"push mapping: {len(alerts)} alerts -> {len(by_key)} unique alerts "
    f"-> {len(all_cases)} cases ({len(attack_cases)} attack cases)"
)
PY

while IFS= read -r case_id; do
  [[ -n "$case_id" ]] || continue
  code="$(curl -sS -o "$TMP/case_${case_id}.json" -w '%{http_code}' \
    "${AUTH[@]}" "$BASE/v1/cases/$case_id")"
  printf '%s' "$code" >"$TMP/code_${case_id}.txt"
done <"$TMP/attack_cases.txt"

python3 - "$TMP" <<'PY'
import json
import sys
from pathlib import Path

tmp = Path(sys.argv[1])
for case_id in (tmp / "attack_cases.txt").read_text(encoding="utf-8").split():
    code = (tmp / f"code_{case_id}.txt").read_text(encoding="utf-8").strip()
    assert code == "200", (case_id, code)
    case = json.loads((tmp / f"case_{case_id}.json").read_text(encoding="utf-8"))
    assert case["case_id"] == case_id, (case["case_id"], case_id)
    assert case["alert_count"] == 1, case
    assert case["severity"] in {"high", "critical", "medium"}, case
PY
pass "(a) each attack alert creates exactly one case with its alert attached"

python3 -m adapters.waf \
  --in adapters/fixtures/waf_sample.jsonl \
  --push "$BASE" --token "$TOKEN" >"$TMP/push2.txt"

if ! cmp -s "$TMP/push1.txt" "$TMP/push2.txt"; then
  fail "(b) re-push returned a different case-id mapping"
fi

curl -sS "${AUTH[@]}" "$BASE/v1/cases?limit=100" >"$TMP/cases_after.json"
python3 - "$TMP/cases_after.json" "$TMP/all_cases.txt" <<'PY'
import json
import sys
from pathlib import Path

listing = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
actual = {item["case_id"] for item in listing["items"]}
expected = set(Path(sys.argv[2]).read_text(encoding="utf-8").split())
assert len(actual) == 5, actual
assert actual == expected, actual ^ expected
PY
pass "(b) re-pushing identical alerts is idempotent (same case ids, no new cases)"

while IFS= read -r case_id; do
  [[ -n "$case_id" ]] || continue
  curl -sS -o "$TMP/audit_${case_id}.json" \
    "${AUTH[@]}" "$BASE/v1/cases/$case_id/audit/verify"
done <"$TMP/all_cases.txt"

python3 - "$TMP" <<'PY'
import json
import sys
from pathlib import Path

tmp = Path(sys.argv[1])
case_ids = (tmp / "all_cases.txt").read_text(encoding="utf-8").split()
assert case_ids, "no cases to verify"
for case_id in case_ids:
    verification = json.loads(
        (tmp / f"audit_{case_id}.json").read_text(encoding="utf-8")
    )
    assert verification["valid"] is True, verification
    assert verification["event_count"] >= 2, verification
print(f"audit chain valid for {len(case_ids)} cases")
PY
pass '(c) audit hash chain valid for every case ({"valid": true})'

set +e
python3 -m adapters.waf \
  --in adapters/fixtures/waf_bad.jsonl \
  --out "$TMP/bad_out.jsonl" >"$TMP/bad_stdout.txt" 2>"$TMP/bad_stderr.txt"
bad_code=$?
set -e
if [[ "$bad_code" -eq 0 ]]; then
  fail "(d) malformed JSONL unexpectedly exited 0"
fi
grep -q "line 1" "$TMP/bad_stderr.txt" || fail "(d) error did not name the malformed line"
grep -q "invalid JSON" "$TMP/bad_stderr.txt" || fail "(d) error did not explain the malformed JSON"
if [[ -e "$TMP/bad_out.jsonl" ]]; then
  fail "(d) adapter wrote partial output before rejecting malformed input"
fi

# The second fixture line is valid JSON that is missing src_ip; prove that a
# missing-required-field error also names the line and never reaches the API.
tail -n 1 adapters/fixtures/waf_bad.jsonl >"$TMP/missing_src.jsonl"
set +e
python3 -m adapters.waf \
  --in "$TMP/missing_src.jsonl" \
  --out "$TMP/missing_out.jsonl" 2>"$TMP/missing_stderr.txt"
missing_code=$?
set -e
if [[ "$missing_code" -eq 0 ]]; then
  fail "(d) missing src_ip unexpectedly exited 0"
fi
grep -q "line 1" "$TMP/missing_stderr.txt" || fail "(d) missing-src_ip error did not name the line"
grep -q "src_ip" "$TMP/missing_stderr.txt" || fail "(d) missing-src_ip error did not explain the field"
if [[ -e "$TMP/missing_out.jsonl" ]]; then
  fail "(d) adapter wrote partial output for missing src_ip"
fi

set +e
python3 -m adapters.waf \
  --in adapters/fixtures/waf_bad.jsonl \
  --push "$BASE" --token "$TOKEN" >"$TMP/bad_push_stdout.txt" 2>"$TMP/bad_push_stderr.txt"
bad_push_code=$?
set -e
if [[ "$bad_push_code" -eq 0 ]]; then
  fail "(d) malformed --push unexpectedly exited 0"
fi

curl -sS "${AUTH[@]}" "$BASE/v1/cases?limit=100" >"$TMP/cases_final.json"
python3 - "$TMP/cases_final.json" <<'PY'
import json
import sys
from pathlib import Path

listing = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
assert len(listing["items"]) == 5, listing
PY
pass "(d) malformed input exits nonzero with a clear line error and pushes nothing"

echo "STAGE0 WAF PASS"
