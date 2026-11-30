"""Run an evidence-model / ExCyTIn sample single-scenario replay against SQLite.

Usage:
    cd soc-agent
    python3 -m app_bare.scenario_runner
    python3 -m app_bare.scenario_runner --db /tmp/w3.db
    python3 -m app_bare.scenario_runner \
        --scenario scenarios/w4_excytin_38/scenario.json --db /tmp/w4.db
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import uuid
from pathlib import Path
from typing import Any

from . import db as db_backend
from .cev import verify_case_claims
from .evidence import (
    add_claim,
    add_evidence_from_alert,
    open_w3_db,
    update_case_snapshot,
)
from .server import BASE_DIR, append_audit, canonical_json, now_iso, validate_alert

DEFAULT_SCENARIO = BASE_DIR / "scenarios" / "w3_phishing_lateral" / "scenario.json"
DEFAULT_DB = BASE_DIR / "var" / "soc.db"
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _insert_alert(
    conn: sqlite3.Connection,
    case_id: str,
    alert: dict[str, Any],
    trace_id: str,
) -> None:
    timestamp = now_iso()
    conn.execute(
        "INSERT INTO alerts "
        "(id, case_id, source, source_type, rule_id, title, description, "
        " severity, observed_at, ingested_at, raw_ref, dedup_key, payload, "
        " labels, taint) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            alert["alert_id"],
            case_id,
            alert["source"],
            alert["source_type"],
            alert["rule_id"],
            alert["title"],
            alert["description"],
            alert["severity"],
            alert["observed_at"],
            timestamp,
            alert["raw_ref"],
            alert["dedup_key"],
            canonical_json(alert),
            canonical_json(alert["labels"]),
            alert["taint"],
        ),
    )
    append_audit(
        conn,
        case_id,
        trace_id,
        "service:connector",
        "alert.ingested",
        {
            "alert_id": alert["alert_id"],
            "source": alert["source"],
            "source_type": alert["source_type"],
            "dedup_key": alert["dedup_key"],
            "severity": alert["severity"],
            "observed_at": alert["observed_at"],
        },
    )


def run_scenario(
    db_path: Path | str = DEFAULT_DB,
    scenario_path: Path | str = DEFAULT_SCENARIO,
) -> dict[str, Any]:
    scenario = json.loads(Path(scenario_path).read_text(encoding="utf-8"))
    scenario_id = scenario["scenario_id"]
    run_id = str(uuid.uuid4())
    case_id = str(uuid.uuid4())
    trace_id = f"scenario:{run_id}"
    started_at = now_iso()
    conn = open_w3_db(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        severity = max(
            (item["alert"]["severity"] for item in scenario["alerts"]),
            key=lambda value: SEVERITY_RANK[value],
        )
        conn.execute(
            "INSERT INTO cases "
            "(id, title, status, severity, scenario_id, evidence_snapshot_hash, "
            " created_at, updated_at) "
            "VALUES (?, ?, 'new', ?, ?, NULL, ?, ?)",
            (case_id, scenario["name"], severity, scenario_id, started_at, started_at),
        )
        conn.execute(
            "INSERT INTO scenario_runs "
            "(run_id, scenario_id, case_id, seed, status, config, "
            " started_at, ended_at, created_at) "
            "VALUES (?, ?, ?, NULL, 'running', ?, ?, NULL, ?)",
            (
                run_id,
                scenario_id,
                case_id,
                canonical_json(
                    {
                        "scenario_path": str(scenario_path),
                        "scenario_window": scenario.get("time_window"),
                    }
                ),
                started_at,
                started_at,
            ),
        )
        append_audit(
            conn,
            case_id,
            trace_id,
            "service:scenario",
            "case.created",
            {"scenario_id": scenario_id, "scenario_run_id": run_id},
        )

        evidence_by_ref: dict[str, str] = {}
        for item in scenario["alerts"]:
            alert = validate_alert(item["alert"])
            # Each replay is isolated from earlier DB rows while keeping the
            # scenario's original IDs in the JSON file.
            alert["alert_id"] = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"soc-agent:{run_id}:alert:{alert['alert_id']}",
                )
            )
            alert["dedup_key"] = f"{run_id}:{alert['dedup_key']}"
            _insert_alert(conn, case_id, alert, trace_id)
            evidence_by_ref[item["ref"]] = add_evidence_from_alert(
                conn, case_id, alert, trace_id
            )

        claim_ids: dict[str, str] = {}
        for spec in scenario["claims"]:
            claim_ids[spec["claim_key"]] = add_claim(
                conn, case_id, spec, evidence_by_ref, trace_id
            )

        snapshot = update_case_snapshot(conn, case_id, trace_id)
        results = verify_case_claims(conn, case_id, trace_id)

        expected_by_key = {
            spec["claim_key"]: spec["expected_status"] for spec in scenario["claims"]
        }
        result_by_id = {result["claim_id"]: result for result in results}
        comparisons = []
        for key, claim_id in claim_ids.items():
            result = result_by_id[claim_id]
            expected = expected_by_key[key]
            comparisons.append(
                {
                    "claim_key": key,
                    "claim_id": claim_id,
                    "expected": expected,
                    "actual": result["status"],
                    "passed": expected == result["status"],
                    "checks": result["checks"],
                }
            )
        passed = all(item["passed"] for item in comparisons)
        statuses = {item["actual"] for item in comparisons}
        case_status = "needs_human" if statuses - {"supported"} else "verifying"
        conn.execute(
            "UPDATE cases SET status = ?, updated_at = ? WHERE id = ?",
            (case_status, now_iso(), case_id),
        )
        append_audit(
            conn,
            case_id,
            trace_id,
            "service:case",
            "case.status_changed",
            {
                "from": "new",
                "to": case_status,
                "reason": "Evidence-model CEV completed",
                "claim_statuses": sorted(statuses),
            },
        )
        ended_at = now_iso()
        conn.execute(
            "UPDATE scenario_runs SET status = ?, ended_at = ? WHERE run_id = ?",
            ("completed" if passed else "failed", ended_at, run_id),
        )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()

    return {
        "scenario_id": scenario_id,
        "run_id": run_id,
        "case_id": case_id,
        "db": db_backend.describe_target(db_path),
        "alerts": len(scenario["alerts"]),
        "evidence": len(evidence_by_ref),
        "claims": len(claim_ids),
        "evidence_snapshot_hash": snapshot,
        "case_status": case_status,
        "passed": passed,
        "comparisons": comparisons,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the evidence-model single-scenario replay")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="SQLite database path")
    parser.add_argument(
        "--scenario", default=str(DEFAULT_SCENARIO), help="scenario JSON path"
    )
    args = parser.parse_args()
    result = run_scenario(args.db, args.scenario)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["passed"] else 1)


if __name__ == "__main__":
    main()
