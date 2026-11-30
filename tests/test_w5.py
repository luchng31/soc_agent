"""Risk-tiered authorization and approval tests.

The tests use the committed ExCyTIn scenario so the policy is exercised
against a real Case snapshot rather than a hand-built shell database.
"""

from __future__ import annotations

import os
import tempfile
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app_bare.actions import (
    CaseClosed,
    IdempotencyConflict,
    InvalidTransition,
    PolicyDenied,
    approve_action,
    execute_action,
    get_action,
    open_w5_db,
    propose_action,
    rollback_action,
)
from app_bare.scenario_runner import run_scenario
from app_bare.server import now_iso, verify_chain

BASE_DIR = Path(__file__).resolve().parents[1]
W4_SCENARIO = BASE_DIR / "scenarios" / "w4_excytin_38" / "scenario.json"


class W5RtaTest(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_gate_env = os.environ.get("SOC_L1_MIN_PLATFORM_GROUPS")
        os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = "1"
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "w5.db"
        self.result = run_scenario(self.db_path, W4_SCENARIO)
        self.assertTrue(self.result["passed"])
        self.claims = {
            item["claim_key"]: item["claim_id"]
            for item in self.result["comparisons"]
        }
        self.case_id = self.result["case_id"]
        self.snapshot = self.result["evidence_snapshot_hash"]
        self.conn = open_w5_db(self.db_path)

    def tearDown(self) -> None:
        self._restore_gate(self._saved_gate_env)
        self.conn.close()
        self.tmp.cleanup()

    @staticmethod
    def _restore_gate(saved: str | None) -> None:
        if saved is None:
            os.environ.pop("SOC_L1_MIN_PLATFORM_GROUPS", None)
        else:
            os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = saved

    def _spec(
        self,
        claim_key: str,
        action_type: str,
        risk_tier: str,
        target: dict,
        *,
        requested_by: str = "agent:responder",
        rollback: bool = True,
        idempotency_key: str | None = None,
        params: dict | None = None,
    ) -> dict:
        return {
            "claim_id": self.claims[claim_key],
            "action_type": action_type,
            "risk_tier": risk_tier,
            "target": target,
            "params": params or {},
            "rollback_plan": (
                {"action": f"undo_{action_type}", "target": target["value"]}
                if rollback
                else None
            ),
            "requested_by": requested_by,
            "idempotency_key": idempotency_key or uuid.uuid4().hex,
        }

    def _propose(self, claim_key: str, action_type: str, risk_tier: str, target: dict, **kwargs) -> dict:
        return propose_action(
            self.conn,
            self.case_id,
            self._spec(claim_key, action_type, risk_tier, target, **kwargs),
            trace_id="test:w5",
        )

    def _set_claim_confidence(self, claim_key: str, value: float) -> None:
        with self.conn:
            self.conn.execute(
                "UPDATE claims SET confidence = ? WHERE claim_id = ?",
                (value, self.claims[claim_key]),
            )

    def test_l0_read_only_is_auto_approved_and_executed(self) -> None:
        action = self._propose(
            "c1_process_injection",
            "read_alert",
            "L0",
            {"type": "host", "value": "win10e"},
            rollback=False,
        )
        self.assertEqual(action["status"], "approved")
        self.assertTrue(action["policy"]["allow"])
        self.assertIsNone(action["approval"])

        executed = execute_action(
            self.conn, action["action_id"], trace_id="test:w5"
        )
        self.assertEqual(executed["status"], "executed")
        self.assertTrue(executed["executed_at"])

    def test_l1_gate_blocks_single_platform_group_by_default(self) -> None:
        saved = os.environ.get("SOC_L1_MIN_PLATFORM_GROUPS")
        os.environ.pop("SOC_L1_MIN_PLATFORM_GROUPS", None)
        self.addCleanup(self._restore_gate, saved)
        target = {"type": "ip", "value": "198.51.100.45"}
        action = self._propose("c2_remote_ip", "block_ip", "L1", target)
        self.assertEqual(action["status"], "blocked_by_policy")
        self.assertFalse(action["policy"]["allow"])
        self.assertEqual(
            action["policy"]["reason"], "l1_platform_groups_insufficient"
        )

    def test_l1_is_auto_approved_executed_and_rolled_back(self) -> None:
        target = {"type": "ip", "value": "198.51.100.45"}
        action = self._propose(
            "c2_remote_ip", "block_ip", "L1", target
        )
        self.assertEqual(action["status"], "approved")
        self.assertIsNone(action["approval"])

        executed = execute_action(
            self.conn, action["action_id"], trace_id="test:w5"
        )
        self.assertEqual(executed["status"], "executed")
        rolled_back = rollback_action(
            self.conn,
            action["action_id"],
            reason="rules rolled back",
            idempotency_key=uuid.uuid4().hex,
            trace_id="test:w5",
        )
        self.assertEqual(rolled_back["status"], "rolled_back")
        self.assertTrue(rolled_back["rolled_back_at"])

    def test_l2_requires_approval_before_execute(self) -> None:
        self._set_claim_confidence("c1_process_injection", 0.5)
        action = self._propose(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "win10e"},
        )
        self.assertEqual(action["status"], "pending_approval")
        with self.assertRaises(PolicyDenied) as caught:
            execute_action(self.conn, action["action_id"], trace_id="test:w5")
        self.assertEqual(caught.exception.reason, "action_status_not_approved")

        approved = approve_action(
            self.conn,
            action["action_id"],
            approver="user:alice",
            decision="approved",
            evidence_snapshot_hash=self.snapshot,
            reason="contain the host",
            trace_id="test:w5",
        )
        self.assertEqual(approved["status"], "approved")
        self.assertEqual(approved["approval"]["status"], "approved")

        executed = execute_action(
            self.conn, action["action_id"], trace_id="test:w5"
        )
        self.assertEqual(executed["status"], "executed")

    def test_l2_same_approver_and_snapshot_mismatch_are_denied(self) -> None:
        self._set_claim_confidence("c1_process_injection", 0.5)
        action = self._propose(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "win10e"},
            requested_by="user:alice",
        )
        with self.assertRaises(PolicyDenied) as caught:
            approve_action(
                self.conn,
                action["action_id"],
                approver="user:alice",
                decision="approved",
                evidence_snapshot_hash=self.snapshot,
                trace_id="test:w5",
            )
        self.assertEqual(caught.exception.reason, "approver_is_requester")

        second = self._propose(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "win10e"},
        )
        with self.assertRaises(PolicyDenied) as caught:
            approve_action(
                self.conn,
                second["action_id"],
                approver="user:bob",
                decision="approved",
                evidence_snapshot_hash="sha256:" + "f" * 64,
                trace_id="test:w5",
            )
        self.assertEqual(caught.exception.reason, "evidence_snapshot_mismatch")

    def test_l2_expired_approval_is_denied_on_execute(self) -> None:
        self._set_claim_confidence("c1_process_injection", 0.5)
        action = self._propose(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "win10e"},
        )
        approved_at = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        approved = approve_action(
            self.conn,
            action["action_id"],
            approver="user:bob",
            decision="approved",
            evidence_snapshot_hash=self.snapshot,
            trace_id="test:w5",
            now=approved_at,
        )
        self.assertIsNotNone(approved["approval"]["expires_at"])
        with self.assertRaises(PolicyDenied) as caught:
            execute_action(
                self.conn,
                action["action_id"],
                trace_id="test:w5",
                now=approved_at + timedelta(minutes=31),
            )
        self.assertEqual(caught.exception.reason, "approval_expired")

    def test_l2_single_source_waits_for_human(self) -> None:
        action = self._propose(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "win10e"},
        )
        self.assertEqual(action["status"], "pending_approval")
        self.assertEqual(action["policy"]["reason"], "l2_pending_approval")
        self.assertIsNone(action["approval"])

    def test_l2_two_source_groups_auto_approve_and_execute(self) -> None:
        from unittest.mock import patch

        with patch(
            "app_bare.actions._platform_source_groups",
            return_value=["edr", "ndr"],
        ):
            action = self._propose(
                "c1_process_injection",
                "isolate_host",
                "L2",
                {"type": "host", "value": "win10e"},
                requested_by="user:analyst",
            )
        self.assertEqual(action["status"], "executed")
        self.assertEqual(action["policy"]["reason"], "l2_auto_evidence_groups")
        self.assertEqual(action["approval"]["approver"], "policy:rta")
        self.assertEqual(action["approval"]["status"], "approved")
        self.assertIsNotNone(action["executed_at"])

        rows = self.conn.execute(
            "SELECT event_type, actor FROM audit_events WHERE case_id = ?",
            (self.case_id,),
        ).fetchall()
        pairs = {(row["event_type"], row["actor"]) for row in rows}
        self.assertIn(("approval.recorded", "policy:rta"), pairs)
        self.assertIn(("action.proposed", "user:analyst"), pairs)

    def test_l2_agent_proposal_never_auto_approves(self) -> None:
        from unittest.mock import patch

        with patch(
            "app_bare.actions._platform_source_groups",
            return_value=["edr", "ndr"],
        ):
            action = self._propose(
                "c1_process_injection",
                "isolate_host",
                "L2",
                {"type": "host", "value": "win10e"},
            )
        self.assertEqual(action["status"], "pending_approval")
        self.assertEqual(action["policy"]["reason"], "l2_pending_approval")
        self.assertIsNone(action["approval"])

        with self.assertRaises(PolicyDenied) as caught:
            execute_action(self.conn, action["action_id"], trace_id="test:w5")
        self.assertEqual(caught.exception.reason, "action_status_not_approved")

    def test_l2_auto_approval_downgrades_when_false_positive_is_active(self) -> None:
        from unittest.mock import patch

        with patch(
            "app_bare.actions.fp_registry.has_active_fp", return_value=True
        ), patch(
            "app_bare.actions._platform_source_groups",
            return_value=["edr", "ndr"],
        ):
            action = self._propose(
                "c1_process_injection",
                "isolate_host",
                "L2",
                {"type": "host", "value": "win10e"},
                requested_by="user:analyst",
            )
        self.assertEqual(action["status"], "pending_approval")
        self.assertEqual(
            action["policy"]["reason"], "l2_pending_approval_fp_active"
        )
        self.assertIsNone(action["approval"])

    def test_l3_and_protected_targets_are_blocked(self) -> None:
        l3 = self._propose(
            "c1_process_injection",
            "wipe_host",
            "L3",
            {"type": "host", "value": "win10e"},
            rollback=False,
        )
        self.assertEqual(l3["status"], "blocked_by_policy")
        self.assertIn("l3_never_allowed", l3["policy"]["reason"])

        protected = self._propose(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "dc-01"},
        )
        self.assertEqual(protected["status"], "blocked_by_policy")
        self.assertEqual(protected["policy"]["reason"], "protected_target")

    def test_unsupported_claim_blocks_reversible_action(self) -> None:
        action = self._propose(
            "c5_exfiltration",
            "block_ip",
            "L1",
            {"type": "ip", "value": "203.0.113.77"},
        )
        self.assertEqual(action["status"], "blocked_by_policy")
        self.assertEqual(action["policy"]["reason"], "claim_not_supported")

    def test_idempotent_reproposal_returns_existing_action(self) -> None:
        key = uuid.uuid4().hex
        target = {"type": "host", "value": "win10e"}
        first = self._propose(
            "c1_process_injection",
            "read_alert",
            "L0",
            target,
            rollback=False,
            idempotency_key=key,
        )
        second = self._propose(
            "c1_process_injection",
            "read_alert",
            "L0",
            target,
            rollback=False,
            idempotency_key=key,
        )
        self.assertEqual(first["action_id"], second["action_id"])
        self.assertTrue(second["deduplicated"])

    def test_rollback_and_execute_transitions_are_guarded(self) -> None:
        action = self._propose(
            "c1_process_injection",
            "read_alert",
            "L0",
            {"type": "host", "value": "win10e"},
            rollback=False,
        )
        with self.assertRaises(InvalidTransition):
            rollback_action(
                self.conn,
                action["action_id"],
                idempotency_key=uuid.uuid4().hex,
                trace_id="test:w5",
            )
        executed = execute_action(
            self.conn, action["action_id"], trace_id="test:w5"
        )
        self.assertEqual(executed["status"], "executed")
        with self.assertRaises(PolicyDenied) as caught:
            execute_action(self.conn, action["action_id"], trace_id="test:w5")
        self.assertEqual(caught.exception.reason, "action_status_not_approved")
        self.assertIsNone(get_action(self.conn, "not-an-action"))

    def test_w5_audit_events_keep_the_chain_valid(self) -> None:
        l1 = self._propose(
            "c2_remote_ip",
            "block_ip",
            "L1",
            {"type": "ip", "value": "198.51.100.45"},
        )
        execute_action(self.conn, l1["action_id"], trace_id="test:w5")
        self._propose(
            "c1_process_injection",
            "wipe_host",
            "L3",
            {"type": "host", "value": "win10e"},
            rollback=False,
        )
        rows = self.conn.execute(
            "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq",
            (self.case_id,),
        ).fetchall()
        self.assertTrue(verify_chain(rows))
        event_types = [row["event_type"] for row in rows]
        self.assertIn("action.proposed", event_types)
        self.assertIn("action.executed", event_types)
        self.assertIn("policy.denied", event_types)

    def test_action_proposed_audit_actor_follows_requested_by(self) -> None:
        self._propose(
            "c2_remote_ip",
            "block_ip",
            "L1",
            {"type": "ip", "value": "198.51.100.45"},
            requested_by="user:analyst",
        )
        row = self.conn.execute(
            "SELECT actor FROM audit_events WHERE case_id = ? "
            "AND event_type = 'action.proposed' ORDER BY event_seq DESC LIMIT 1",
            (self.case_id,),
        ).fetchone()
        self.assertEqual(row["actor"], "user:analyst")

        self._propose(
            "c2_remote_ip",
            "block_ip",
            "L1",
            {"type": "ip", "value": "198.51.100.45"},
        )
        row = self.conn.execute(
            "SELECT actor FROM audit_events WHERE case_id = ? "
            "AND event_type = 'action.proposed' ORDER BY event_seq DESC LIMIT 1",
            (self.case_id,),
        ).fetchone()
        self.assertEqual(row["actor"], "agent:responder")

    def _clone_case_with_claim(self) -> tuple[str, str]:
        src = self.conn.execute("SELECT * FROM cases WHERE id = ?", (self.case_id,)).fetchone()
        new_case_id = str(uuid.uuid4())
        case_values = {key: src[key] for key in src.keys()}
        case_values["id"] = new_case_id
        self.conn.execute(
            f"INSERT INTO cases ({', '.join(case_values)}) "
            f"VALUES ({', '.join('?' * len(case_values))})",
            list(case_values.values()),
        )
        claim = self.conn.execute(
            "SELECT * FROM claims WHERE case_id = ? LIMIT 1", (self.case_id,)
        ).fetchone()
        new_claim_id = str(uuid.uuid4())
        claim_values = {key: claim[key] for key in claim.keys()}
        claim_values["claim_id"] = new_claim_id
        claim_values["case_id"] = new_case_id
        self.conn.execute(
            f"INSERT INTO claims ({', '.join(claim_values)}) "
            f"VALUES ({', '.join('?' * len(claim_values))})",
            list(claim_values.values()),
        )
        return new_case_id, new_claim_id

    def test_idempotency_key_conflicts_across_cases(self) -> None:
        other_case_id, other_claim_id = self._clone_case_with_claim()
        spec = self._spec(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "win10e"},
            idempotency_key="cross-case-key-01",
        )
        propose_action(self.conn, self.case_id, spec)
        other_spec = dict(spec, claim_id=other_claim_id, idempotency_key="cross-case-key-01")
        with self.assertRaises(IdempotencyConflict) as caught:
            propose_action(self.conn, other_case_id, other_spec)
        self.assertEqual(caught.exception.reason, "idempotency_conflict")

    def test_case_closed_blocks_action_lifecycle(self) -> None:
        self._set_claim_confidence("c1_process_injection", 0.5)
        action = self._propose(
            "c1_process_injection",
            "isolate_host",
            "L2",
            {"type": "host", "value": "win10e"},
        )
        self.assertEqual(action["status"], "pending_approval")

        self.conn.execute(
            "UPDATE cases SET status = 'closed', updated_at = ? WHERE id = ?",
            (now_iso(), self.case_id),
        )

        with self.assertRaises(CaseClosed):
            self._propose(
                "c2_remote_ip",
                "block_ip",
                "L1",
                {"type": "ip", "value": "198.51.100.45"},
            )
        with self.assertRaises(CaseClosed):
            approve_action(
                self.conn,
                action["action_id"],
                approver="user:bob",
                decision="approved",
                evidence_snapshot_hash=self.snapshot,
                trace_id="test:w5",
            )
        with self.assertRaises(CaseClosed):
            execute_action(self.conn, action["action_id"], trace_id="test:w5")
        with self.assertRaises(CaseClosed):
            rollback_action(
                self.conn,
                action["action_id"],
                reason="after close",
                idempotency_key="rollback-frozen-1",
                trace_id="test:w5",
            )


if __name__ == "__main__":
    unittest.main()
