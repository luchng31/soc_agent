"""Risk-tiered response RTA pilot: replay the ExCyTIn sample Case, then exercise L0-L3 decisions.

Run:
    python3 -m app_bare.w5_demo --db /tmp/w5-pilot.db

The executor is simulated. No host, firewall, EDR or network change is made.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from .actions import (
    approve_action,
    execute_action,
    get_action,
    open_w5_db,
    propose_action,
    rollback_action,
)
from .scenario_runner import run_scenario
from .server import BASE_DIR, verify_chain

DEFAULT_SCENARIO = BASE_DIR / "scenarios" / "w4_excytin_38" / "scenario.json"
DEFAULT_DB = BASE_DIR / "var" / "w5_pilot.db"


def _summary(action: dict[str, Any]) -> dict[str, Any]:
    return {
        "action_id": action["action_id"],
        "action_type": action["action_type"],
        "risk_tier": action["risk_tier"],
        "target": action["target"],
        "status": action["status"],
        "policy_reason": (action.get("policy") or {}).get("reason"),
        "approval": action.get("approval"),
    }


def _spec(
    claim_id: str,
    action_type: str,
    risk_tier: str,
    target: dict[str, Any],
    key: str,
    *,
    requested_by: str = "agent:responder",
    rollback: bool = True,
) -> dict[str, Any]:
    return {
        "claim_id": claim_id,
        "action_type": action_type,
        "risk_tier": risk_tier,
        "target": target,
        "params": {"pilot": "w5"},
        "rollback_plan": (
            {"action": f"undo_{action_type}", "target": target["value"]}
            if rollback
            else None
        ),
        "requested_by": requested_by,
        "idempotency_key": key,
        "dry_run": {"mode": "simulation"},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the risk-tiered response RTA pilot on ExCyTIn sample data")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="SQLite database path")
    parser.add_argument(
        "--scenario", default=str(DEFAULT_SCENARIO), help="scenario JSON path"
    )
    args = parser.parse_args()

    # The committed ExCyTIn sample pilot is a single-source (EDR) scenario.  Relax only
    # the L1 group gate so the demo can exercise the full lifecycle; L2 keeps
    # its multi-source default and therefore demonstrates human approval.
    os.environ.setdefault("SOC_L1_MIN_PLATFORM_GROUPS", "1")
    scenario_result = run_scenario(args.db, args.scenario)
    if not scenario_result["passed"]:
        raise SystemExit("ExCyTIn sample scenario did not pass; refusing to run risk-tiered response pilot")

    case_id = scenario_result["case_id"]
    run_id = scenario_result["run_id"]
    claims = {
        item["claim_key"]: item["claim_id"]
        for item in scenario_result["comparisons"]
    }
    trace_id = f"w5:{run_id}"
    key_prefix = f"w5-demo:{run_id}"
    conn = open_w5_db(args.db)
    try:
        l0 = propose_action(
            conn,
            case_id,
            _spec(
                claims["c1_process_injection"],
                "read_alert",
                "L0",
                {"type": "host", "value": "win10e"},
                f"{key_prefix}:l0",
                rollback=False,
            ),
            trace_id,
        )
        l0_executed = execute_action(conn, l0["action_id"], trace_id=trace_id)

        l1 = propose_action(
            conn,
            case_id,
            _spec(
                claims["c2_remote_ip"],
                "block_ip",
                "L1",
                {"type": "ip", "value": "198.51.100.45"},
                f"{key_prefix}:l1",
            ),
            trace_id,
        )
        l1_executed = execute_action(conn, l1["action_id"], trace_id=trace_id)
        l1_rolled_back = rollback_action(
            conn,
            l1["action_id"],
            reason="pilot rollback",
            idempotency_key=f"{key_prefix}:l1:rollback",
            trace_id=trace_id,
        )

        l2 = propose_action(
            conn,
            case_id,
            _spec(
                claims["c1_process_injection"],
                "isolate_host",
                "L2",
                {"type": "host", "value": "win10e"},
                f"{key_prefix}:l2",
            ),
            trace_id,
        )
        l2_approved = approve_action(
            conn,
            l2["action_id"],
            approver="user:secops",
            decision="approved",
            evidence_snapshot_hash=scenario_result["evidence_snapshot_hash"],
            reason="single-source L2 requires human approval",
            trace_id=trace_id,
        )
        l2_executed = execute_action(
            conn, l2["action_id"], trace_id=trace_id
        )
        l2_rolled_back = rollback_action(
            conn,
            l2["action_id"],
            reason="pilot rollback",
            idempotency_key=f"{key_prefix}:l2:rollback",
            trace_id=trace_id,
        )

        l3 = propose_action(
            conn,
            case_id,
            _spec(
                claims["c1_process_injection"],
                "wipe_host",
                "L3",
                {"type": "host", "value": "win10e"},
                f"{key_prefix}:l3",
                rollback=False,
            ),
            trace_id,
        )
        protected = propose_action(
            conn,
            case_id,
            _spec(
                claims["c1_process_injection"],
                "isolate_host",
                "L2",
                {"type": "host", "value": "dc-01"},
                f"{key_prefix}:protected",
            ),
            trace_id,
        )

        audit_rows = conn.execute(
            "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq",
            (case_id,),
        ).fetchall()
        chain_valid = verify_chain(audit_rows)
        action_summaries = []
        for original in [l0, l1, l2, l3, protected]:
            final = get_action(conn, original["action_id"]) or original
            summary = _summary(final)
            summary["policy_reason"] = (original.get("policy") or {}).get("reason")
            action_summaries.append(summary)
        passed = (
            l0_executed["status"] == "executed"
            and l1_executed["status"] == "executed"
            and l1_rolled_back["status"] == "rolled_back"
            and l2["status"] == "pending_approval"
            and (l2.get("policy") or {}).get("reason") == "l2_pending_approval"
            and l2_approved["status"] == "approved"
            and l2_executed["status"] == "executed"
            and l2_rolled_back["status"] == "rolled_back"
            and l3["status"] == "blocked_by_policy"
            and protected["status"] == "blocked_by_policy"
            and chain_valid
        )
        result = {
            "pilot": "w5-rta",
            "db": str(Path(args.db).resolve()),
            "case_id": case_id,
            "run_id": run_id,
            "case_status": scenario_result["case_status"],
            "evidence_snapshot_hash": scenario_result["evidence_snapshot_hash"],
            "alerts": scenario_result["alerts"],
            "claims": len(claims),
            "actions": action_summaries,
            "audit_events": len(audit_rows),
            "chain_valid": chain_valid,
            "passed": passed,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if not passed:
            raise SystemExit(1)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
