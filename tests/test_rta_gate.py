"""Direct RTA unit tests for the L1 group gate and L2 auto-containment gate."""
from __future__ import annotations

import os
import unittest
from datetime import datetime, timedelta, timezone

from app_bare import rta


def _action() -> dict:
    return {
        "action_id": "0a11b5c2-0000-4000-8000-000000000001",
        "case_id": "3d5f7e90-0000-4000-8000-000000000002",
        "claim_id": "7c9b1d3f-0000-4000-8000-000000000003",
        "action_type": "block_ip",
        "risk_tier": "L1",
        "target": {
            "type": "ip",
            "value": "203.0.113.9",
            "in_scope": True,
            "protected": False,
        },
        "params": {},
        "rollback_plan": {"action": "unblock_ip"},
        "status": "proposed",
        "requested_by": "agent:responder",
        "idempotency_key": "gate-0001",
        "evidence_snapshot_hash": "sha256:snapshot-1",
    }


_CASE = {"evidence_snapshot_hash": "sha256:snapshot-1"}


def _claim(groups: list[str]) -> dict:
    return {
        "claim_id": "7c9b1d3f-0000-4000-8000-000000000003",
        "status": "supported",
        "platform_source_groups": groups,
    }


def _l2_action() -> dict:
    return {
        "action_id": "0a11b5c2-0000-4000-8000-000000000004",
        "case_id": "3d5f7e90-0000-4000-8000-000000000002",
        "claim_id": "7c9b1d3f-0000-4000-8000-000000000003",
        "action_type": "isolate_host",
        "risk_tier": "L2",
        "target": {
            "type": "host",
            "value": "win10e",
            "in_scope": True,
            "protected": False,
        },
        "params": {},
        "rollback_plan": {"action": "unisolate_host"},
        "status": "proposed",
        "requested_by": "user:analyst",
        "idempotency_key": "gate-0002",
        "evidence_snapshot_hash": "sha256:snapshot-1",
    }


def _agent_l2_action() -> dict:
    action = dict(_l2_action(), requested_by="agent:responder")
    action["idempotency_key"] = "gate-0002-agent"
    return action


def _l2_claim(
    groups: list[str], verified_at: str = "2026-01-01T00:00:00+00:00"
) -> dict:
    return {
        "claim_id": "7c9b1d3f-0000-4000-8000-000000000003",
        "status": "supported",
        "verified_at": verified_at,
        "platform_source_groups": groups,
    }


def _approval(approver: str, now: datetime) -> dict:
    return {
        "status": "approved",
        "approver": approver,
        "evidence_snapshot_hash": "sha256:snapshot-1",
        "expires_at": (now + timedelta(minutes=10)).isoformat(),
    }


class L1PlatformGroupGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = os.environ.get("SOC_L1_MIN_PLATFORM_GROUPS")

    def tearDown(self) -> None:
        if self._saved_env is None:
            os.environ.pop("SOC_L1_MIN_PLATFORM_GROUPS", None)
        else:
            os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = self._saved_env

    def test_two_platform_groups_auto_approve(self) -> None:
        decision = rta.authorize("propose", _action(), _claim(["edr", "ndr"]), _CASE)
        self.assertTrue(decision["allow"], decision)

    def test_single_platform_group_is_denied(self) -> None:
        decision = rta.authorize("propose", _action(), _claim(["ndr"]), _CASE)
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "l1_platform_groups_insufficient")

    def test_no_platform_groups_is_denied(self) -> None:
        decision = rta.authorize("propose", _action(), _claim([]), _CASE)
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "l1_platform_groups_insufficient")

    def test_env_override_relaxes_gate(self) -> None:
        os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = "1"
        decision = rta.authorize("propose", _action(), _claim(["ndr"]), _CASE)
        self.assertTrue(decision["allow"], decision)

    def test_invalid_env_keeps_default_two(self) -> None:
        os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = "not-a-number"
        decision = rta.authorize("propose", _action(), _claim(["ndr"]), _CASE)
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "l1_platform_groups_insufficient")


class L2AutoContainmentGateTest(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = os.environ.get("SOC_L2_MIN_PLATFORM_GROUPS")

    def tearDown(self) -> None:
        if self._saved_env is None:
            os.environ.pop("SOC_L2_MIN_PLATFORM_GROUPS", None)
        else:
            os.environ["SOC_L2_MIN_PLATFORM_GROUPS"] = self._saved_env

    def test_two_source_groups_auto_approve(self) -> None:
        decision = rta.authorize(
            "propose", _l2_action(), _l2_claim(["edr", "ndr"]), _CASE
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(
            decision["reason"], "l2_auto_evidence_groups"
        )

    def test_agent_proposed_l2_never_auto_approves(self) -> None:
        decision = rta.authorize(
            "propose", _agent_l2_action(), _l2_claim(["edr", "ndr"]), _CASE
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(decision["reason"], "l2_pending_approval")

    def test_agent_proposed_l1_still_gates_on_groups(self) -> None:
        action = dict(_action(), requested_by="agent:responder")
        action["idempotency_key"] = "gate-0001-agent"
        decision = rta.authorize(
            "propose", action, _claim(["edr", "ndr"]), _CASE
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(decision["reason"], "l1_reversible")

    def test_single_source_group_waits_for_human(self) -> None:
        decision = rta.authorize(
            "propose", _l2_action(), _l2_claim(["edr"]), _CASE
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(decision["reason"], "l2_pending_approval")

    def test_unverified_two_groups_wait_for_human(self) -> None:
        decision = rta.authorize(
            "propose",
            _l2_action(),
            _l2_claim(["edr", "ndr"], verified_at=""),
            _CASE,
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(decision["reason"], "l2_pending_approval")

    def test_env_override_relaxes_gate(self) -> None:
        os.environ["SOC_L2_MIN_PLATFORM_GROUPS"] = "1"
        decision = rta.authorize(
            "propose", _l2_action(), _l2_claim(["edr"]), _CASE
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(decision["reason"], "l2_auto_evidence_groups")

    def test_invalid_env_keeps_default_two(self) -> None:
        os.environ["SOC_L2_MIN_PLATFORM_GROUPS"] = "not-a-number"
        below = rta.authorize(
            "propose", _l2_action(), _l2_claim(["edr"]), _CASE
        )
        self.assertEqual(below["reason"], "l2_pending_approval")
        enough = rta.authorize(
            "propose", _l2_action(), _l2_claim(["edr", "ndr"]), _CASE
        )
        self.assertEqual(enough["reason"], "l2_auto_evidence_groups")

    def test_policy_approver_marks_auto_execution(self) -> None:
        now = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        action = _l2_action()
        action["status"] = "approved"
        decision = rta.authorize(
            "execute",
            action,
            _l2_claim(["edr", "ndr"]),
            _CASE,
            _approval("policy:rta", now),
            now,
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(decision["reason"], "l2_policy_auto_approved")

    def test_human_approver_marks_human_execution(self) -> None:
        now = datetime(2026, 1, 1, 0, 0, tzinfo=timezone.utc)
        action = _l2_action()
        action["status"] = "approved"
        decision = rta.authorize(
            "execute",
            action,
            _l2_claim(["edr"]),
            _CASE,
            _approval("user:bob", now),
            now,
        )
        self.assertTrue(decision["allow"], decision)
        self.assertEqual(decision["reason"], "l2_human_approved")


if __name__ == "__main__":
    unittest.main()
