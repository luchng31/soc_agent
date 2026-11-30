from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path

from app_bare.evidence import open_w3_db
from app_bare.scenario_runner import run_scenario
from app_bare.server import verify_chain


class W3ScenarioTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "w3.db"
        self.result = run_scenario(self.db_path)

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def test_expected_claim_statuses(self) -> None:
        actual = {
            item["claim_key"]: item["actual"] for item in self.result["comparisons"]
        }
        self.assertEqual(
            actual,
            {
                "c1": "supported",
                "c2": "supported",
                "c3": "insufficient",
                "c4": "refuted",
            },
        )
        self.assertTrue(self.result["passed"])
        self.assertEqual(self.result["case_status"], "needs_human")

    def test_evidence_and_claims_persisted(self) -> None:
        conn = open_w3_db(self.db_path)
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 6
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 6
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0], 4
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM claim_evidence").fetchone()[0], 5
            )
            snapshot = conn.execute(
                "SELECT evidence_snapshot_hash FROM cases WHERE id = ?",
                (self.result["case_id"],),
            ).fetchone()[0]
            self.assertTrue(snapshot.startswith("sha256:"))
        finally:
            conn.close()

    def test_audit_chain_and_append_only_trigger(self) -> None:
        conn = open_w3_db(self.db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq",
                (self.result["case_id"],),
            ).fetchall()
            self.assertGreater(len(rows), 0)
            self.assertTrue(verify_chain(rows))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "DELETE FROM audit_events WHERE case_id = ?",
                    (self.result["case_id"],),
                )
        finally:
            conn.rollback()
            conn.close()

    def test_second_run_is_isolated(self) -> None:
        second = run_scenario(self.db_path)
        self.assertTrue(second["passed"])
        self.assertNotEqual(second["case_id"], self.result["case_id"])
        conn = open_w3_db(self.db_path)
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0], 2
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM scenario_runs").fetchone()[0], 2
            )
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
