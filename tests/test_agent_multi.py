"""End-to-end tests for the multi-agent graph."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import tempfile
import unittest
import uuid
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

AGENT_AVAILABLE = importlib.util.find_spec("pydantic") is not None
LANGGRAPH_AVAILABLE = importlib.util.find_spec("langgraph") is not None

if AGENT_AVAILABLE:
    from app_bare import cev
    from app_bare import evidence as evidence_mod
    from app_bare import server as core
    from app_w6.agent.budget import Budget, BudgetExceeded, estimate_tokens
    from app_w6.agent.graph import run_agent_case
    from app_w6.agent.llm import LlmResult, LlmUsage
    from app_w6.agent.tools import (
        ToolArgumentError,
        ToolBudgetExceeded,
        ToolGateway,
        ToolNotAllowed,
    )
    from app_w6.config import load_settings
    from fake_llm import TRIAGE_OUTPUT

PLANNER_OUTPUT: dict[str, Any] = {
    "objective": "Determine whether ws-test-01 executed an encoded PowerShell payload.",
    "allowed_tools": ["list_evidence", "list_claims"],
    "max_steps": 4,
    "hypotheses": [
        {
            "claim_type": "observation",
            "text": "Office spawned encoded PowerShell on ws-test-01.",
            "entity_refs": [{"type": "host", "value": "ws-test-01"}],
        }
    ],
    "rationale": "Start from existing evidence; loghub is not required.",
}

RESPONDER_OUTPUT: dict[str, Any] = {
    "action": "propose",
    "claim_id": "",
    "action_type": "isolate_host",
    "risk_tier": "L2",
    "target": {"type": "host", "value": "ws-test-01"},
    "params": {},
    "rollback_plan": "Re-enable the host from the EDR console.",
    "rationale": "The compromised endpoint is the right containment target.",
}


class ScriptedLlm:
    def __init__(
        self,
        claim_draft: dict[str, Any],
        *,
        investigator_steps: list[dict[str, Any]] | None = None,
        planner: dict[str, Any] | None = None,
        responder: dict[str, Any] | None = None,
    ) -> None:
        self.claim_draft = claim_draft
        self.planner = planner or PLANNER_OUTPUT
        self.responder = responder or RESPONDER_OUTPUT
        self.investigator_steps = list(
            investigator_steps
            if investigator_steps is not None
            else [
                {
                    "action": "call_tool",
                    "tool": "list_evidence",
                    "arguments": {"limit": 10},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "Read the evidence IDs before drafting a claim.",
                },
                {
                    "action": "finish",
                    "tool": None,
                    "arguments": {},
                    "claim_drafts": [claim_draft],
                    "summary": "One observation is supported by the EDR evidence.",
                    "rationale": "The evidence covers the host and the time window.",
                },
            ]
        )
        self.calls: list[str] = []
        self.triage_prompts: list[str] = []
        self.planner_payloads: list[dict[str, Any]] = []
        self.investigator_payloads: list[dict[str, Any]] = []
        self.responder_payloads: list[dict[str, Any]] = []

    def _payload(self, user_prompt: str) -> dict[str, Any] | None:
        if "\n" not in user_prompt:
            return None
        try:
            value = json.loads(user_prompt.split("\n", 1)[1])
        except (TypeError, ValueError):
            return None
        return value if isinstance(value, dict) else None

    def complete_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema: type,
        agent: str,
    ) -> LlmResult:
        self.calls.append(agent)
        payload = self._payload(user_prompt)
        if agent == "triage":
            self.triage_prompts.append(user_prompt)
            data = TRIAGE_OUTPUT
        elif agent == "planner":
            if payload is not None:
                self.planner_payloads.append(payload)
            data = self.planner
        elif agent == "investigator":
            if payload is not None:
                self.investigator_payloads.append(payload)
            data = self.investigator_steps.pop(0)
        elif agent == "responder":
            if payload is None:
                raise AssertionError("responder payload missing")
            self.responder_payloads.append(payload)
            supported = [
                item for item in payload["claims"] if item["status"] == "supported"
            ]
            data = {**self.responder, "claim_id": supported[0]["claim_id"]}
        else:  # pragma: no cover - unexpected agent
            raise AssertionError(f"unexpected agent: {agent}")
        output = schema.model_validate(data)
        text = json.dumps(data, ensure_ascii=False, sort_keys=True)
        usage = LlmUsage(
            call_id=str(uuid.uuid4()),
            model="fake-model",
            prompt_hash=hashlib.sha256(
                (system_prompt + user_prompt).encode("utf-8")
            ).hexdigest(),
            response_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            input_tokens=100,
            output_tokens=20,
            latency_ms=5,
            finish_reason="stop",
            raw_text=text,
        )
        return LlmResult(output=output, usages=[usage])


@unittest.skipUnless(AGENT_AVAILABLE, "pydantic is not installed")
@unittest.skipUnless(LANGGRAPH_AVAILABLE, "langgraph is not installed")
class MultiAgentTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "multi.db"
        core.init_full_db(self.db_path)
        self.conn = core.connect(self.db_path)
        self.addCleanup(self.conn.close)
        self.settings = replace(
            load_settings(),
            llm_api_key="test-key",
            llm_model="fake-model",
            agent_max_steps=8,
            agent_max_tool_calls=4,
            agent_max_tokens=10000,
            agent_max_wall_clock=120,
        )

    def _create_case(
        self, description: str = "Office spawned an encoded PowerShell command"
    ) -> tuple[str, str]:
        case_id = str(uuid.uuid4())
        alert_id = str(uuid.uuid4())
        evidence_id = str(uuid.uuid4())
        created = core.now_iso()
        observed_dt = datetime.now(timezone.utc) - timedelta(minutes=10)
        self.observed_at = observed_dt.isoformat(timespec="seconds").replace(
            "+00:00", "Z"
        )
        self.window_before = (observed_dt - timedelta(minutes=10)).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z")
        self.window_after = (observed_dt + timedelta(minutes=5)).isoformat(
            timespec="seconds"
        ).replace("+00:00", "Z")
        payload = {
            "entities": [
                {"type": "host", "value": "ws-test-01", "role": "victim"},
                {"type": "user", "value": "alice", "role": "actor"},
            ],
            "labels": {"origin": "multi-agent-test"},
        }
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute(
            "INSERT INTO cases "
            "(id, title, status, severity, scenario_id, created_at, updated_at) "
            "VALUES (?, ?, 'new', ?, NULL, ?, ?)",
            (case_id, "multi-agent: encoded PowerShell", "high", created, created),
        )
        self.conn.execute(
            "INSERT INTO alerts "
            "(id, case_id, source, source_type, rule_id, title, description, "
            " severity, observed_at, ingested_at, raw_ref, dedup_key, payload, "
            " labels, taint) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                alert_id,
                case_id,
                "multi-tests",
                "edr",
                "test-multi-001",
                "Encoded PowerShell",
                description,
                "high",
                "2026-11-13T08:10:00Z",
                created,
                "test://multi-alert",
                f"test:{uuid.uuid4()}",
                core.canonical_json(payload),
                core.canonical_json({"origin": "multi-agent-test"}),
                "untrusted",
            ),
        )
        self.conn.execute(
            "INSERT INTO evidence "
            "(evidence_id, case_id, source_type, source_group, source, "
            " observed_at, collected_at, content_hash, trust, entity_refs, "
            " summary, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                evidence_id,
                case_id,
                "edr",
                "edr",
                "edr-test",
                self.observed_at,
                created,
                "sha256:" + hashlib.sha256(evidence_id.encode()).hexdigest(),
                "trusted",
                core.canonical_json(["host:ws-test-01"]),
                "PowerShell spawned by Office on ws-test-01",
                created,
            ),
        )
        core.append_audit(
            self.conn,
            case_id,
            "trace-multi",
            "user:analyst",
            "case.created",
            {"alert_id": alert_id},
        )
        core.append_audit(
            self.conn,
            case_id,
            "trace-multi",
            "user:analyst",
            "alert.ingested",
            {"alert_id": alert_id},
        )
        self.conn.execute("COMMIT")
        return case_id, evidence_id

    def _claim_draft(self, evidence_id: str) -> dict[str, Any]:
        return {
            "claim_key": "c1_powershell",
            "claim_type": "observation",
            "text": "Office spawned an encoded PowerShell process on ws-test-01.",
            "confidence": 0.6,
            "entities": ["host:ws-test-01"],
            "evidence_ids": [evidence_id],
            "time_window": {
                "not_before": self.window_before,
                "not_after": self.window_after,
            },
        }

    def _supported_claim(self, case_id: str, evidence_id: str) -> str:
        claim_id = evidence_mod.add_claim(
            self.conn,
            case_id,
            {
                "claim_key": "c1_powershell",
                "claim_type": "observation",
                "text": "Office spawned an encoded PowerShell process on ws-test-01.",
                "confidence": 0.6,
                "entities": ["host:ws-test-01"],
                "links": [
                    {"evidence_ref": evidence_id, "relation": "supports"}
                ],
                "time_window": {
                    "not_before": self.window_before,
                    "not_after": self.window_after,
                },
                "created_by": "agent:investigator",
            },
            {evidence_id: evidence_id},
            "trace-multi",
        )
        result = cev.verify_claim(self.conn, claim_id, "trace-multi")
        self.assertEqual(result["status"], "supported")
        evidence_mod.update_case_snapshot(self.conn, case_id, "trace-multi")
        return claim_id

    def test_full_graph_proposes_action(self) -> None:
        case_id, evidence_id = self._create_case()
        llm = ScriptedLlm(self._claim_draft(evidence_id))

        final = run_agent_case(
            self.conn,
            self.settings,
            llm,
            case_id,
            "trace-multi",
            "user:analyst",
        )

        self.assertEqual(final["phase"], "awaiting_approval")
        case = self.conn.execute(
            "SELECT * FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        self.assertEqual(case["status"], "awaiting_approval")

        claims = self.conn.execute(
            "SELECT * FROM claims WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(len(claims), 1)
        self.assertEqual(claims[0]["status"], "supported")

        actions = self.conn.execute(
            "SELECT * FROM actions WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["status"], "pending_approval")
        self.assertEqual(actions[0]["risk_tier"], "L2")

        runs = self.conn.execute(
            "SELECT node FROM agent_runs WHERE case_id = ?", (case_id,)
        ).fetchall()
        nodes = [row["node"] for row in runs]
        self.assertEqual(nodes.count("triage"), 1)
        self.assertEqual(nodes.count("planner"), 1)
        self.assertEqual(nodes.count("investigator"), 2)
        self.assertEqual(nodes.count("verifier"), 1)
        self.assertEqual(nodes.count("responder"), 1)

        tool_rows = self.conn.execute(
            "SELECT tool, status FROM tool_calls WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(
            {(row["tool"], row["status"]) for row in tool_rows},
            {("list_evidence", "ok"), ("propose_action", "ok")},
        )
        self.assertGreaterEqual(int(final["budget"]["tool_calls"]), 2)
        self.assertTrue(
            core.verify_chain(
                self.conn.execute(
                    "SELECT * FROM audit_events ORDER BY event_seq ASC"
                ).fetchall()
            )
        )

    def test_unlisted_tool_stops_and_goes_to_human(self) -> None:
        case_id, evidence_id = self._create_case()
        llm = ScriptedLlm(
            self._claim_draft(evidence_id),
            investigator_steps=[
                {
                    "action": "call_tool",
                    "tool": "run_investigation",
                    "arguments": {},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "Try the deterministic investigator.",
                }
            ],
        )

        final = run_agent_case(
            self.conn,
            self.settings,
            llm,
            case_id,
            "trace-multi",
            "user:analyst",
        )

        self.assertEqual(final["phase"], "needs_human")
        self.assertIn("tool_error:ToolNotAllowed", str(final["stop_reason"]))
        case = self.conn.execute(
            "SELECT status FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        self.assertEqual(case["status"], "needs_human")
        denied = self.conn.execute(
            "SELECT * FROM tool_calls WHERE case_id = ? AND status = 'denied'",
            (case_id,),
        ).fetchall()
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["tool"], "run_investigation")

    def test_tool_budget_stops_loop(self) -> None:
        case_id, evidence_id = self._create_case()
        llm = ScriptedLlm(
            self._claim_draft(evidence_id),
            investigator_steps=[
                {
                    "action": "call_tool",
                    "tool": "list_evidence",
                    "arguments": {"limit": 10},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "First tool call.",
                },
                {
                    "action": "call_tool",
                    "tool": "list_claims",
                    "arguments": {},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "Second tool call should exceed the budget.",
                },
            ],
        )
        settings = replace(self.settings, agent_max_tool_calls=1)

        final = run_agent_case(
            self.conn, settings, llm, case_id, "trace-multi", "user:analyst"
        )

        self.assertEqual(final["phase"], "needs_human")
        self.assertEqual(final["stop_reason"], "budget:max_tool_calls")
        rows = self.conn.execute(
            "SELECT tool, status, error FROM tool_calls WHERE case_id = ?",
            (case_id,),
        ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["status"], "ok")

    def test_plan_step_limit_stops_investigator(self) -> None:
        case_id, evidence_id = self._create_case()
        llm = ScriptedLlm(
            self._claim_draft(evidence_id),
            planner={**PLANNER_OUTPUT, "max_steps": 1},
            investigator_steps=[
                {
                    "action": "call_tool",
                    "tool": "list_evidence",
                    "arguments": {"limit": 10},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "First and only planned step.",
                },
                {
                    "action": "call_tool",
                    "tool": "list_claims",
                    "arguments": {},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "This should exceed the plan.",
                },
            ],
        )

        final = run_agent_case(
            self.conn,
            self.settings,
            llm,
            case_id,
            "trace-multi",
            "user:analyst",
        )

        self.assertEqual(final["stop_reason"], "plan_steps_exhausted")
        self.assertEqual(final["phase"], "needs_human")
        rows = self.conn.execute(
            "SELECT tool FROM tool_calls WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual([row["tool"] for row in rows], ["list_evidence"])

    def test_investigator_cannot_call_propose_action(self) -> None:
        case_id, evidence_id = self._create_case()
        llm = ScriptedLlm(
            self._claim_draft(evidence_id),
            planner={
                **PLANNER_OUTPUT,
                "allowed_tools": ["list_evidence", "propose_action"],
            },
            investigator_steps=[
                {
                    "action": "call_tool",
                    "tool": "propose_action",
                    "arguments": {},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "Try to bypass the responder role.",
                }
            ],
        )

        final = run_agent_case(
            self.conn,
            self.settings,
            llm,
            case_id,
            "trace-multi",
            "user:analyst",
        )

        self.assertEqual(final["phase"], "needs_human")
        self.assertIn("tool_error:ToolNotAllowed", str(final["stop_reason"]))
        row = self.conn.execute(
            "SELECT tool, status, error FROM tool_calls WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        self.assertEqual(row["tool"], "propose_action")
        self.assertEqual(row["status"], "denied")
        self.assertEqual(row["error"], "not_in_plan")

    def test_gateway_budget_denies_tool(self) -> None:
        case_id, _ = self._create_case()
        settings = replace(self.settings, agent_max_tool_calls=1)
        gateway = ToolGateway(
            self.conn,
            settings,
            case_id=case_id,
            trace_id="trace-multi",
            actor="user:analyst",
            budget=Budget.from_settings(settings),
        )
        gateway.call("list_evidence", {})
        with self.assertRaises(ToolBudgetExceeded):
            gateway.call("list_claims", {})
        row = self.conn.execute(
            "SELECT status, error FROM tool_calls WHERE case_id = ? "
            "ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (case_id,),
        ).fetchone()
        self.assertEqual(row["status"], "denied")
        self.assertIn("budget:max_tool_calls", row["error"])

    def test_gateway_blocks_unknown_tool_and_l3(self) -> None:
        case_id, _ = self._create_case()
        gateway = ToolGateway(
            self.conn,
            self.settings,
            case_id=case_id,
            trace_id="trace-multi",
            actor="user:analyst",
            budget=Budget.from_settings(self.settings),
        )
        with self.assertRaises(ToolNotAllowed):
            gateway.call("rm_rf", {})
        with self.assertRaises(ToolArgumentError):
            gateway.call(
                "propose_action",
                {
                    "claim_id": str(uuid.uuid4()),
                    "action_type": "isolate_host",
                    "risk_tier": "L3",
                    "target": {"type": "host", "value": "ws-test-01"},
                },
            )
        denied = self.conn.execute(
            "SELECT tool, status FROM tool_calls WHERE case_id = ?",
            (case_id,),
        ).fetchall()
        self.assertEqual(len(denied), 2)
        self.assertTrue(all(row["status"] == "denied" for row in denied))

    def test_responder_receives_claim_text_and_confidence(self) -> None:
        case_id, evidence_id = self._create_case()
        llm = ScriptedLlm(self._claim_draft(evidence_id))

        final = run_agent_case(
            self.conn,
            self.settings,
            llm,
            case_id,
            "trace-multi",
            "user:analyst",
        )

        self.assertEqual(final["phase"], "awaiting_approval")
        self.assertTrue(llm.responder_payloads)
        claims = llm.responder_payloads[-1]["claims"]
        self.assertEqual(len(claims), 1)
        claim = claims[0]
        self.assertEqual(claim["status"], "supported")
        self.assertEqual(claim["claim_type"], "observation")
        self.assertIn("encoded PowerShell", claim["text"])
        self.assertAlmostEqual(float(claim["confidence"]), 0.6)
        self.assertIn("host:ws-test-01", claim["entities"])
        self.assertIsNotNone(claim["time_window"])

    def test_reinvestigation_loop_after_insufficient_claim(self) -> None:
        case_id, evidence_id = self._create_case()
        bad = self._claim_draft(evidence_id)
        bad["claim_key"] = "c1_bad"
        bad["text"] = "Office spawned PowerShell on ws-other."
        bad["entities"] = ["host:ws-other"]
        good = self._claim_draft(evidence_id)
        good["claim_key"] = "c2_good"
        llm = ScriptedLlm(
            good,
            investigator_steps=[
                {
                    "action": "call_tool",
                    "tool": "list_evidence",
                    "arguments": {"limit": 10},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "Read the evidence before drafting.",
                },
                {
                    "action": "finish",
                    "tool": None,
                    "arguments": {},
                    "claim_drafts": [bad],
                    "summary": "First pass draft.",
                    "rationale": "Draft on the wrong host.",
                },
                {
                    "action": "call_tool",
                    "tool": "list_evidence",
                    "arguments": {"limit": 10},
                    "claim_drafts": [],
                    "summary": None,
                    "rationale": "Re-read after verification feedback.",
                },
                {
                    "action": "finish",
                    "tool": None,
                    "arguments": {},
                    "claim_drafts": [good],
                    "summary": "Second pass draft.",
                    "rationale": "Grounded draft on ws-test-01.",
                },
            ],
        )

        final = run_agent_case(
            self.conn,
            self.settings,
            llm,
            case_id,
            "trace-multi",
            "user:analyst",
        )

        self.assertEqual(final["phase"], "awaiting_approval")
        runs = self.conn.execute(
            "SELECT node FROM agent_runs WHERE case_id = ?", (case_id,)
        ).fetchall()
        nodes = [row["node"] for row in runs]
        self.assertEqual(nodes.count("planner"), 2)
        self.assertEqual(nodes.count("investigator"), 4)
        self.assertEqual(nodes.count("verifier"), 2)
        self.assertEqual(nodes.count("responder"), 1)

        self.assertEqual(len(llm.planner_payloads), 2)
        feedback = llm.planner_payloads[1]["verification_feedback"]
        self.assertTrue(feedback)
        self.assertEqual(feedback[0]["claim_key"], "c1_bad")
        self.assertIn("entity_grounding", feedback[0]["failed_checks"])

        statuses = sorted(
            row["status"]
            for row in self.conn.execute(
                "SELECT status FROM claims WHERE case_id = ?", (case_id,)
            ).fetchall()
        )
        self.assertEqual(statuses, ["insufficient", "supported"])

        actions = self.conn.execute(
            "SELECT status FROM actions WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["status"], "pending_approval")

    def test_propose_action_requires_grounded_target(self) -> None:
        case_id, evidence_id = self._create_case()
        claim_id = self._supported_claim(case_id, evidence_id)
        gateway = ToolGateway(
            self.conn,
            self.settings,
            case_id=case_id,
            trace_id="trace-multi",
            actor="user:analyst",
            budget=Budget.from_settings(self.settings),
        )

        with self.assertRaises(ToolArgumentError):
            gateway.call(
                "propose_action",
                {
                    "claim_id": claim_id,
                    "action_type": "isolate_host",
                    "risk_tier": "L2",
                    "target": {"type": "host", "value": "evil-host"},
                    "params": {},
                    "rollback_plan": "Re-enable the host.",
                },
            )
        count = self.conn.execute(
            "SELECT COUNT(*) FROM actions WHERE case_id = ?", (case_id,)
        ).fetchone()[0]
        self.assertEqual(int(count), 0)

        result = gateway.call(
            "propose_action",
            {
                "claim_id": claim_id,
                "action_type": "isolate_host",
                "risk_tier": "L2",
                "target": {"type": "host", "value": "ws-test-01"},
                "params": {},
                "rollback_plan": "Re-enable the host.",
            },
        )
        self.assertEqual(result["status"], "pending_approval")

    def test_propose_action_type_must_match_target(self) -> None:
        case_id, evidence_id = self._create_case()
        claim_id = self._supported_claim(case_id, evidence_id)
        gateway = ToolGateway(
            self.conn,
            self.settings,
            case_id=case_id,
            trace_id="trace-multi",
            actor="user:analyst",
            budget=Budget.from_settings(self.settings),
        )

        with self.assertRaises(ToolArgumentError):
            gateway.call(
                "propose_action",
                {
                    "claim_id": claim_id,
                    "action_type": "block_ip",
                    "risk_tier": "L1",
                    "target": {"type": "host", "value": "ws-test-01"},
                    "params": {},
                    "rollback_plan": "Remove the block.",
                },
            )

    def test_alert_description_is_compacted(self) -> None:
        from app_w6.agent.nodes.triage import run_triage

        case_id, evidence_id = self._create_case(description="A" * 5000)
        llm = ScriptedLlm(self._claim_draft(evidence_id))

        run_triage(
            self.conn,
            self.settings,
            llm,
            case_id,
            "trace-multi",
            "user:analyst",
        )

        prompt = llm.triage_prompts[0]
        self.assertIn("[truncated]", prompt)
        self.assertLess(len(prompt), 6000)
        payload = json.loads(prompt.split("\n", 1)[1])
        self.assertLessEqual(len(payload["alerts"][0]["description"]), 1200)

    def test_input_budget_stops_planner_before_call(self) -> None:
        case_id, evidence_id = self._create_case()
        llm = ScriptedLlm(self._claim_draft(evidence_id))
        settings = replace(self.settings, agent_max_tokens=50)

        final = run_agent_case(
            self.conn, settings, llm, case_id, "trace-multi", "user:analyst"
        )

        self.assertEqual(final["phase"], "needs_human")
        self.assertIn("budget:max_tokens", str(final["stop_reason"]))
        self.assertIn("triage", llm.calls)
        self.assertNotIn("planner", llm.calls)

    def test_claim_window_is_clamped_to_case_window(self) -> None:
        from app_w6.agent.nodes.verifier import run_verifier

        case_id, evidence_id = self._create_case()
        self.conn.execute(
            "UPDATE cases SET status = 'investigating' WHERE id = ?", (case_id,)
        )
        draft = self._claim_draft(evidence_id)
        draft["time_window"]["not_after"] = "2099-01-01T00:00:00Z"

        result = run_verifier(
            self.conn,
            self.settings,
            case_id,
            "trace-multi",
            "user:analyst",
            [draft],
        )

        claim = result["claims"][0]
        self.assertEqual(claim["status"], "supported")
        self.assertTrue(claim["window_clamped"])
        row = self.conn.execute(
            "SELECT not_after FROM claim_time_windows WHERE claim_id = ?",
            (claim["claim_id"],),
        ).fetchone()
        parsed = datetime.fromisoformat(
            str(row["not_after"]).replace("Z", "+00:00")
        )
        self.assertLess(parsed, datetime(2099, 1, 1, tzinfo=timezone.utc))
        self.assertLess(
            parsed, datetime.now(timezone.utc) + timedelta(minutes=10)
        )

    def test_budget_estimate_and_precheck(self) -> None:
        self.assertGreaterEqual(estimate_tokens("中文" * 10), 20)
        budget = Budget(max_tokens=100, tokens=10)
        with self.assertRaises(BudgetExceeded):
            budget.check_input(91)
        budget.check_input(90)


if __name__ == "__main__":
    unittest.main()
