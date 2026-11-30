"""Unit tests for the multi-agent triage node and the LLM client."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

AGENT_AVAILABLE = importlib.util.find_spec("pydantic") is not None
LANGGRAPH_AVAILABLE = importlib.util.find_spec("langgraph") is not None

if AGENT_AVAILABLE:
    from app_bare import server as core
    from app_w6.agent.checkpoint import (
        CheckpointConflict,
        checkpoint_target,
        open_checkpointer,
        setup_checkpointer,
        verify_resume_version,
    )
    from app_w6.agent.llm import (
        LlmError,
        LlmNotConfigured,
        LlmSchemaError,
        OpenAICompatibleClient,
    )
    from app_w6.agent.nodes.triage import TriageConflict, run_triage
    from app_w6.agent.recovery import mark_needs_human
    from app_w6.agent.state import TriageOutput
    from app_w6.config import load_settings
    from fake_llm import TRIAGE_OUTPUT, FakeLlm


class _Completions:
    def __init__(self, outcomes: list[Any]) -> None:
        self.outcomes = list(outcomes)
        self.calls = 0

    def create(self, **kwargs: Any) -> Any:
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class _FakeOpenAI:
    def __init__(self, outcomes: list[Any]) -> None:
        self.chat = SimpleNamespace(completions=_Completions(outcomes))


def _completion(content: str) -> Any:
    return SimpleNamespace(
        choices=[
            SimpleNamespace(
                message=SimpleNamespace(content=content),
                finish_reason="stop",
            )
        ],
        usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5),
    )


@unittest.skipUnless(AGENT_AVAILABLE, "pydantic is not installed")
class TriageNodeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "agent.db"
        core.init_full_db(self.db_path)
        self.conn = core.connect(self.db_path)
        self.addCleanup(self.conn.close)
        self.settings = replace(
            load_settings(),
            llm_api_key="test-key",
            llm_model="fake-model",
        )

    def _create_case(self) -> str:
        case_id = str(uuid.uuid4())
        alert_id = str(uuid.uuid4())
        timestamp = core.now_iso()
        payload = {
            "entities": [
                {"type": "host", "value": "ws-test-01", "role": "victim"},
                {"type": "user", "value": "alice", "role": "actor"},
            ],
            "labels": {"origin": "unit-test"},
        }
        self.conn.execute("BEGIN IMMEDIATE")
        self.conn.execute(
            "INSERT INTO cases "
            "(id, title, status, severity, scenario_id, created_at, updated_at) "
            "VALUES (?, ?, 'new', ?, NULL, ?, ?)",
            (
                case_id,
                "w6-tests: Suspicious PowerShell",
                "high",
                timestamp,
                timestamp,
            ),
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
                "w6-tests",
                "edr",
                "test-001",
                "Suspicious PowerShell",
                "Encoded command launched from Office",
                "high",
                "2026-11-13T08:00:00Z",
                timestamp,
                "test://alert",
                f"test:{uuid.uuid4()}",
                core.canonical_json(payload),
                core.canonical_json({"origin": "unit-test"}),
                "untrusted",
            ),
        )
        core.append_audit(
            self.conn,
            case_id,
            "trace-unit",
            "user:analyst",
            "case.created",
            {"alert_id": alert_id, "title": "Suspicious PowerShell"},
        )
        core.append_audit(
            self.conn,
            case_id,
            "trace-unit",
            "user:analyst",
            "alert.ingested",
            {"alert_id": alert_id, "source": "w6-tests"},
        )
        self.conn.execute("COMMIT")
        return case_id

    def _audit_rows(self) -> list:
        return self.conn.execute(
            "SELECT * FROM audit_events ORDER BY event_seq ASC"
        ).fetchall()

    def test_triage_completes_and_audits(self) -> None:
        case_id = self._create_case()
        llm = FakeLlm()

        output = run_triage(
            self.conn, self.settings, llm, case_id, "trace-unit", "user:analyst"
        )

        self.assertEqual(output["severity"], "high")
        case = self.conn.execute(
            "SELECT * FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        self.assertEqual(case["status"], "triaged")
        self.assertEqual(int(case["state_version"]), 2)

        runs = self.conn.execute(
            "SELECT * FROM agent_runs WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "completed")
        self.assertEqual(runs[0]["agent"], "triage")
        self.assertEqual(runs[0]["prompt_version"], "triage-v1")
        self.assertEqual(json.loads(runs[0]["output_json"])["priority"], "P1")
        self.assertEqual(int(runs[0]["input_tokens"]), 120)
        self.assertEqual(int(runs[0]["output_tokens"]), 40)

        calls = self.conn.execute(
            "SELECT * FROM llm_calls WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["model"], "fake-model")

        rows = self._audit_rows()
        self.assertTrue(core.verify_chain(rows))
        types = [row["event_type"] for row in rows]
        self.assertIn("case.status_changed", types)
        self.assertIn("agent.step", types)
        step = next(
            json.loads(row["payload"])
            for row in rows
            if row["event_type"] == "agent.step"
        )
        self.assertEqual(step["status"], "completed")
        self.assertEqual(step["entity_count"], 2)
        self.assertEqual(step["hypothesis_count"], 1)
        self.assertEqual(step["severity"], {"from": "high", "to": "high"})

    def test_retry_is_idempotent(self) -> None:
        case_id = self._create_case()
        llm = FakeLlm()

        first = run_triage(
            self.conn, self.settings, llm, case_id, "trace-unit", "user:analyst"
        )
        second = run_triage(
            self.conn, self.settings, llm, case_id, "trace-unit", "user:analyst"
        )

        self.assertEqual(first, second)
        self.assertEqual(len(llm.calls), 1)
        runs = self.conn.execute(
            "SELECT * FROM agent_runs WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(len(runs), 1)
        self.assertTrue(core.verify_chain(self._audit_rows()))

    def test_manual_triage_conflicts(self) -> None:
        case_id = self._create_case()
        self.conn.execute(
            "UPDATE cases SET status = 'triaged', state_version = 2 WHERE id = ?",
            (case_id,),
        )
        llm = FakeLlm()

        with self.assertRaises(TriageConflict):
            run_triage(
                self.conn,
                self.settings,
                llm,
                case_id,
                "trace-unit",
                "user:analyst",
            )

        self.assertEqual(len(llm.calls), 0)

    def test_schema_failure_records_failed_step(self) -> None:
        case_id = self._create_case()
        llm = FakeLlm([LlmSchemaError("bad json", [])])

        with self.assertRaises(LlmSchemaError):
            run_triage(
                self.conn,
                self.settings,
                llm,
                case_id,
                "trace-unit",
                "user:analyst",
            )

        case = self.conn.execute(
            "SELECT * FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        self.assertEqual(case["status"], "new")
        self.assertEqual(int(case["state_version"]), 1)

        runs = self.conn.execute(
            "SELECT * FROM agent_runs WHERE case_id = ?", (case_id,)
        ).fetchall()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["status"], "failed")
        self.assertIn("bad json", runs[0]["error"])

        rows = self._audit_rows()
        self.assertTrue(core.verify_chain(rows))
        step = next(
            json.loads(row["payload"])
            for row in rows
            if row["event_type"] == "agent.step"
        )
        self.assertEqual(step["status"], "failed")
        self.assertEqual(step["error"], "LlmSchemaError")

    def test_llm_requires_api_key(self) -> None:
        settings = replace(self.settings, llm_api_key="")
        client = OpenAICompatibleClient(settings)

        with self.assertRaises(LlmNotConfigured):
            client.complete_json(
                system_prompt="system",
                user_prompt="user",
                schema=TriageOutput,
                agent="triage",
            )

    def test_llm_repairs_invalid_json_once(self) -> None:
        responses = iter(
            [
                (
                    "not json",
                    {
                        "model": "fake-model",
                        "input_tokens": 10,
                        "output_tokens": 2,
                        "finish_reason": "stop",
                    },
                ),
                (
                    json.dumps(TRIAGE_OUTPUT),
                    {
                        "model": "fake-model",
                        "input_tokens": 12,
                        "output_tokens": 30,
                        "finish_reason": "stop",
                    },
                ),
            ]
        )

        def chat(messages: list[dict[str, str]], json_mode: bool):
            return next(responses)

        client = OpenAICompatibleClient(self.settings, chat=chat)
        result = client.complete_json(
            system_prompt="system",
            user_prompt="user",
            schema=TriageOutput,
            agent="triage",
        )

        self.assertEqual(len(result.usages), 2)
        self.assertEqual(result.output.model_dump()["severity"], "high")
        self.assertEqual(result.usages[-1].input_tokens, 12)
        self.assertEqual(len(result.usages[-1].prompt_hash), 64)

    def test_llm_repair_exhausted(self) -> None:
        def chat(messages: list[dict[str, str]], json_mode: bool):
            return (
                "not json",
                {
                    "model": "fake-model",
                    "input_tokens": 1,
                    "output_tokens": 1,
                    "finish_reason": "stop",
                },
            )

        client = OpenAICompatibleClient(self.settings, chat=chat)

        with self.assertRaises(LlmSchemaError) as raised:
            client.complete_json(
                system_prompt="system",
                user_prompt="user",
                schema=TriageOutput,
                agent="triage",
            )

        self.assertEqual(len(raised.exception.usages), 2)

    def test_checkpoint_is_disabled_for_sqlite(self) -> None:
        self.assertIsNone(checkpoint_target(self.settings))
        self.assertFalse(setup_checkpointer(self.settings))
        with open_checkpointer(self.settings) as saver:
            self.assertIsNone(saver)

    def test_checkpoint_target_detects_postgres(self) -> None:
        settings = replace(self.settings, db_url="postgresql://u:p@h/db")
        self.assertEqual(checkpoint_target(settings), "postgresql://u:p@h/db")

    def test_resume_version_accepts_missing_or_equal(self) -> None:
        verify_resume_version(None, 1)
        verify_resume_version({}, 1)
        verify_resume_version({"state_version": 1}, 1)

    def test_resume_version_rejects_stale(self) -> None:
        with self.assertRaises(CheckpointConflict):
            verify_resume_version({"state_version": 1}, 2)

    @unittest.skipUnless(LANGGRAPH_AVAILABLE, "langgraph is not installed")
    def test_graph_runs_triage(self) -> None:
        from app_w6.agent.graph import run_agent_triage

        case_id = self._create_case()
        result = run_agent_triage(
            self.conn,
            self.settings,
            FakeLlm(),
            case_id,
            "trace-unit",
            "user:analyst",
        )

        self.assertEqual(result["phase"], "triaged")
        self.assertEqual(result["triage"]["severity"], "high")
        self.assertEqual(result["step"], 2)

    def test_stale_checkpoint_is_not_resumed(self) -> None:
        from app_w6.agent.graph import run_agent_triage

        case_id = self._create_case()
        self.conn.execute(
            "UPDATE cases SET state_version = 2 WHERE id = ?", (case_id,)
        )

        class FakeGraph:
            def get_state(self, config):
                return SimpleNamespace(values={"state_version": 1})

            def invoke(self, *args, **kwargs):
                raise AssertionError("stale checkpoint must not invoke the graph")

        with mock.patch(
            "app_w6.agent.graph.build_graph", return_value=FakeGraph()
        ):
            with self.assertRaises(CheckpointConflict):
                run_agent_triage(
                    self.conn,
                    self.settings,
                    FakeLlm(),
                    case_id,
                    "trace-unit",
                    "user:analyst",
                    checkpointer=object(),
                )

    def test_needs_human_recovery_is_audited(self) -> None:
        case_id = self._create_case()

        self.assertTrue(
            mark_needs_human(
                self.conn,
                case_id,
                "trace-unit",
                "service:worker",
                "checkpoint_conflict: stale checkpoint",
            )
        )

        case = self.conn.execute(
            "SELECT * FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        self.assertEqual(case["status"], "needs_human")
        self.assertEqual(int(case["state_version"]), 2)

        rows = self._audit_rows()
        self.assertTrue(core.verify_chain(rows))
        event = next(
            json.loads(row["payload"])
            for row in rows
            if row["event_type"] == "case.status_changed"
            and json.loads(row["payload"])["to"] == "needs_human"
        )
        self.assertEqual(event["from"], "new")
        self.assertIn("checkpoint_conflict", event["reason"])

        self.assertFalse(
            mark_needs_human(
                self.conn,
                case_id,
                "trace-unit",
                "service:worker",
                "again",
            )
        )
        self.assertEqual(len(self._audit_rows()), len(rows))

    def test_llm_retries_transient_errors(self) -> None:
        fake = _FakeOpenAI(
            [
                TimeoutError("slow"),
                TimeoutError("slow"),
                _completion(json.dumps(TRIAGE_OUTPUT)),
            ]
        )
        client = OpenAICompatibleClient(self.settings)
        client._client = fake

        with mock.patch("app_w6.agent.llm.time.sleep"):
            result = client.complete_json(
                system_prompt="system",
                user_prompt="user",
                schema=TriageOutput,
                agent="triage",
            )

        self.assertEqual(fake.chat.completions.calls, 3)
        self.assertEqual(result.output.model_dump()["severity"], "high")

    def test_llm_does_not_retry_non_transient_errors(self) -> None:
        fake = _FakeOpenAI([ValueError("bad request")])
        client = OpenAICompatibleClient(self.settings)
        client._client = fake

        with self.assertRaises(LlmError):
            client.complete_json(
                system_prompt="system",
                user_prompt="user",
                schema=TriageOutput,
                agent="triage",
            )

        self.assertEqual(fake.chat.completions.calls, 1)

    def test_llm_retry_is_bounded(self) -> None:
        fake = _FakeOpenAI(
            [TimeoutError("a"), TimeoutError("b"), TimeoutError("c")]
        )
        client = OpenAICompatibleClient(self.settings)
        client._client = fake

        with mock.patch("app_w6.agent.llm.time.sleep"):
            with self.assertRaises(LlmError):
                client.complete_json(
                    system_prompt="system",
                    user_prompt="user",
                    schema=TriageOutput,
                    agent="triage",
                )

        self.assertEqual(fake.chat.completions.calls, 3)


if __name__ == "__main__":
    unittest.main()
