"""Retention job tests: redact, audit, and never delete audit history."""

from __future__ import annotations

import json
import tempfile
import types
import unittest
import uuid
from pathlib import Path

from app_bare import server as core
from app_w6.retention import RetentionPolicy, run_retention


class _FakeObjects:
    enabled = True

    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.settings = types.SimpleNamespace(
            minio_report_bucket="reports", minio_bucket="raw"
        )
        self.puts: list[tuple] = []

    def put_bytes(self, bucket, key, data, content_type):
        if self.fail:
            raise RuntimeError("minio down")
        self.puts.append((bucket, key, data, content_type))
        return f"s3://{bucket}/{key}"

    def delete_prefix(self, bucket, prefix):
        return 0


class RetentionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "retention.db"
        core.init_full_db(self.path)
        self.conn = core.connect(self.path)
        self.addCleanup(self.conn.close)
        self.case_id = str(uuid.uuid4())
        old = "2020-01-01T00:00:00.000Z"
        self.conn.execute(
            "INSERT INTO cases "
            "(id, title, status, severity, resolution, closed_at, "
            " created_at, updated_at) "
            "VALUES (?, ?, 'closed', 'high', 'true_positive', ?, ?, ?)",
            (self.case_id, "old closed case", old, old, old),
        )
        self.conn.execute(
            "INSERT INTO alerts "
            "(id, case_id, source, source_type, rule_id, title, description, "
            " severity, observed_at, ingested_at, raw_ref, dedup_key, payload, "
            " labels, taint) "
            "VALUES (?, ?, 'waf', 'waf', 'r1', 'old alert', 'raw body', "
            " 'high', ?, ?, 'waf://old', 'old:1', ?, '{}', 'untrusted')",
            (
                str(uuid.uuid4()),
                self.case_id,
                old,
                old,
                core.canonical_json(
                    {"entities": [{"type": "ip", "value": "203.0.113.10"}]}
                ),
            ),
        )
        self.conn.execute(
            "INSERT INTO tool_calls "
            "(call_id, case_id, trace_id, agent, tool, args_hash, status, "
            " error, latency_ms, created_at) "
            "VALUES (?, ?, 't', 'agent', 'list_evidence', 'hash', 'error', "
            " 'secret error text', 5, ?)",
            (str(uuid.uuid4()), self.case_id, old),
        )

    def test_dry_run_changes_nothing(self) -> None:
        summary = run_retention(
            self.conn,
            RetentionPolicy(closed_case_days=30, tool_error_days=30),
            actor="test:retention",
            dry_run=True,
        )
        self.assertEqual(summary["closed_cases"], 1)
        self.assertEqual(summary["alerts_redacted"], 1)
        self.assertEqual(summary["tool_errors_redacted"], 1)
        payload = self.conn.execute(
            "SELECT payload FROM alerts WHERE case_id = ?", (self.case_id,)
        ).fetchone()["payload"]
        self.assertIn("entities", payload)
        error = self.conn.execute(
            "SELECT error FROM tool_calls WHERE case_id = ?", (self.case_id,)
        ).fetchone()["error"]
        self.assertEqual(error, "secret error text")
        runs = self.conn.execute(
            "SELECT COUNT(*) AS n FROM retention_runs"
        ).fetchone()["n"]
        self.assertEqual(int(runs), 0)

    def test_apply_redacts_and_keeps_audit(self) -> None:
        summary = run_retention(
            self.conn,
            RetentionPolicy(closed_case_days=30, tool_error_days=30),
            actor="test:retention",
            dry_run=False,
        )
        self.assertEqual(summary["alerts_redacted"], 1)
        self.assertEqual(summary["tool_errors_redacted"], 1)
        payload = self.conn.execute(
            "SELECT payload FROM alerts WHERE case_id = ?", (self.case_id,)
        ).fetchone()["payload"]
        self.assertTrue(json.loads(payload)["redacted"])
        error = self.conn.execute(
            "SELECT error FROM tool_calls WHERE case_id = ?", (self.case_id,)
        ).fetchone()["error"]
        self.assertIsNone(error)

        rows = self.conn.execute(
            "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq",
            (self.case_id,),
        ).fetchall()
        self.assertTrue(core.verify_chain(rows))
        events = self.conn.execute(
            "SELECT event_type FROM audit_events WHERE case_id = ?",
            (self.case_id,),
        ).fetchall()
        self.assertIn("case.retention_applied", {row["event_type"] for row in events})

        runs = self.conn.execute(
            "SELECT * FROM retention_runs WHERE run_id = ?",
            (summary["run_id"],),
        ).fetchone()
        self.assertIsNotNone(runs)
        self.assertEqual(int(runs["dry_run"]), 0)

    def test_archive_happens_before_redaction(self) -> None:
        objects = _FakeObjects()
        summary = run_retention(
            self.conn,
            RetentionPolicy(closed_case_days=30, tool_error_days=30),
            actor="test:retention",
            dry_run=False,
            object_store=objects,
        )
        self.assertEqual(summary["archived_cases"], 1)
        self.assertEqual(len(objects.puts), 1)
        self.assertIn("retention/", objects.puts[0][1])
        payload = self.conn.execute(
            "SELECT payload FROM alerts WHERE case_id = ?", (self.case_id,)
        ).fetchone()["payload"]
        self.assertTrue(json.loads(payload)["redacted"])

    def test_archive_failure_skips_redaction(self) -> None:
        objects = _FakeObjects(fail=True)
        summary = run_retention(
            self.conn,
            RetentionPolicy(closed_case_days=30, tool_error_days=30),
            actor="test:retention",
            dry_run=False,
            object_store=objects,
        )
        self.assertEqual(summary["archived_cases"], 0)
        self.assertEqual(summary["alerts_redacted"], 0)
        self.assertTrue(summary["archive_errors"])
        payload = self.conn.execute(
            "SELECT payload FROM alerts WHERE case_id = ?", (self.case_id,)
        ).fetchone()["payload"]
        self.assertIn("entities", payload)

    def test_second_run_is_idempotent(self) -> None:
        policy = RetentionPolicy(closed_case_days=30, tool_error_days=30)
        run_retention(
            self.conn, policy, actor="test:retention", dry_run=False
        )
        summary = run_retention(
            self.conn, policy, actor="test:retention", dry_run=True
        )
        self.assertEqual(summary["alerts_redacted"], 0)
        self.assertEqual(summary["tool_errors_redacted"], 0)


if __name__ == "__main__":
    unittest.main()
