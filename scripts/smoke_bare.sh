#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
AUTH_HDR=(-H "Authorization: Bearer ${SOC_BARE_ANALYST_TOKEN:-bare-analyst-alpha7}")
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

python3 - "$TMP/alert.json" <<'PY'
import json
import sys
import uuid

alert = {
    "alert_id": str(uuid.uuid4()),
    "source": "edr-lab",
    "source_type": "edr",
    "rule_id": "proc_powershell_encoded",
    "title": "Encoded PowerShell spawned by Office",
    "description": "WINWORD.EXE spawned powershell.exe with -enc",
    "severity": "high",
    "observed_at": "2026-11-02T08:00:00Z",
    "entities": [
        {"type": "host", "value": "ws-023", "role": "target"},
        {"type": "user", "value": "LAB\\alice", "role": "actor"},
    ],
    "raw_ref": "minio://alerts/2026/11/02/smoke-alert.json",
    "dedup_key": f"edr-lab:proc_powershell_encoded:ws-023:{uuid.uuid4()}",
    "taint": "untrusted",
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(alert, fh)
PY

code="$(curl -sS -o "$TMP/create.json" -w '%{http_code}' \
  -X POST "$BASE_URL/v1/alerts" \
  "${AUTH_HDR[@]}" \
  -H 'Content-Type: application/json' \
  -H 'X-Request-ID: smoke-bare-create' \
  --data-binary "@$TMP/alert.json")"
[[ "$code" == "202" ]]

case_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["case_id"])' "$TMP/create.json")"

code="$(curl -sS -o "$TMP/case.json" -w '%{http_code}' "${AUTH_HDR[@]}" "$BASE_URL/v1/cases/$case_id")"
[[ "$code" == "200" ]]

code="$(curl -sS -o "$TMP/audit.json" -w '%{http_code}' "${AUTH_HDR[@]}" "$BASE_URL/v1/cases/$case_id/audit")"
[[ "$code" == "200" ]]

code="$(curl -sS -o "$TMP/duplicate.json" -w '%{http_code}' \
  -X POST "$BASE_URL/v1/alerts" \
  "${AUTH_HDR[@]}" \
  -H 'Content-Type: application/json' \
  -H 'X-Request-ID: smoke-bare-duplicate' \
  --data-binary "@$TMP/alert.json")"
[[ "$code" == "202" ]]

curl -sS "${AUTH_HDR[@]}" "$BASE_URL/v1/cases?limit=10" > "$TMP/list.json"

python3 - "$TMP/create.json" "$TMP/case.json" "$TMP/audit.json" "$TMP/duplicate.json" "$TMP/list.json" <<'PY'
import json
import sys

create = json.load(open(sys.argv[1]))
case = json.load(open(sys.argv[2]))
audit = json.load(open(sys.argv[3]))
duplicate = json.load(open(sys.argv[4]))
listing = json.load(open(sys.argv[5]))

assert create["deduplicated"] is False, create
assert case["case_id"] == create["case_id"], case
assert case["alert_count"] == 1, case
assert case["status"] == "new", case
assert [e["event_seq"] for e in audit["items"]] == [1, 2], audit
assert [e["event_type"] for e in audit["items"]] == ["case.created", "alert.ingested"], audit
assert audit["chain_valid"] is True, audit
assert duplicate["deduplicated"] is True, duplicate
assert duplicate["case_id"] == create["case_id"], duplicate
assert any(item["case_id"] == create["case_id"] for item in listing["items"]), listing
print(json.dumps({
    "case_id": create["case_id"],
    "alert_count": case["alert_count"],
    "audit_events": len(audit["items"]),
    "chain_valid": audit["chain_valid"],
    "duplicate_deduplicated": duplicate["deduplicated"],
    "list_contains_case": True,
}, ensure_ascii=False))
PY

echo "SMOKE PASS"
