from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from adapters.excytin import build_scenario
from app_bare.evidence import open_w3_db
from app_bare.scenario_runner import run_scenario
from app_bare.server import verify_chain

BASE_DIR = Path(__file__).resolve().parents[1]
SCENARIO_PATH = BASE_DIR / "scenarios" / "w4_excytin_38" / "scenario.json"
INCIDENT_DIR = Path(
    "/tmp/w4-excytin/data_anonymized/incidents/incident_38"
)


class W4ExCyTInScenarioTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tempdir.name) / "w4.db"
        self.scenario = json.loads(SCENARIO_PATH.read_text(encoding="utf-8"))
        self.result = run_scenario(self.db_path, SCENARIO_PATH)

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def test_expected_claim_statuses(self) -> None:
        actual = {
            item["claim_key"]: item["actual"] for item in self.result["comparisons"]
        }
        self.assertEqual(
            actual,
            {
                "c1_process_injection": "supported",
                "c2_remote_ip": "supported",
                "c3_user_context": "supported",
                "c4_single_host": "refuted",
                "c5_exfiltration": "insufficient",
            },
        )
        self.assertTrue(self.result["passed"])
        self.assertEqual(self.result["case_status"], "needs_human")

    def test_scenario_shape_and_alert_identity(self) -> None:
        self.assertEqual(len(self.scenario["alerts"]), 16)
        self.assertEqual(len(self.scenario["claims"]), 5)
        alerts = [item["alert"] for item in self.scenario["alerts"]]
        self.assertEqual(len({item["alert_id"] for item in alerts}), 16)
        self.assertEqual(len({item["dedup_key"] for item in alerts}), 16)
        self.assertEqual({item["source_type"] for item in alerts}, {"edr"})
        self.assertEqual(
            {item["ref"] for item in self.scenario["alerts"]},
            {f"a{i:02d}" for i in range(1, 17)},
        )

    def test_evidence_and_claims_persisted(self) -> None:
        conn = open_w3_db(self.db_path)
        try:
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 16
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 16
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM claims").fetchone()[0], 5
            )
            self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM claim_evidence").fetchone()[0], 6
            )
            snapshot = conn.execute(
                "SELECT evidence_snapshot_hash FROM cases WHERE id = ?",
                (self.result["case_id"],),
            ).fetchone()[0]
            self.assertTrue(snapshot.startswith("sha256:"))
        finally:
            conn.close()

    def test_audit_chain(self) -> None:
        conn = open_w3_db(self.db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq",
                (self.result["case_id"],),
            ).fetchall()
            self.assertGreater(len(rows), 0)
            self.assertTrue(verify_chain(rows))
        finally:
            conn.close()

    @unittest.skipUnless(
        INCIDENT_DIR.is_dir(), "local ExCyTIn incident 38 sample is unavailable"
    )
    def test_adapter_rebuilds_the_committed_scenario(self) -> None:
        rebuilt = build_scenario(INCIDENT_DIR)
        self.assertEqual(rebuilt["scenario_id"], self.scenario["scenario_id"])
        self.assertEqual(len(rebuilt["alerts"]), 16)
        self.assertEqual(len(rebuilt["claims"]), 5)
        self.assertEqual(
            [item["alert"]["alert_id"] for item in rebuilt["alerts"]],
            [item["alert"]["alert_id"] for item in self.scenario["alerts"]],
        )
        self.assertEqual(
            [item["claim_key"] for item in rebuilt["claims"]],
            [item["claim_key"] for item in self.scenario["claims"]],
        )
        self.assertEqual(
            rebuilt["source"]["provider_incident_id"],
            self.scenario["source"]["provider_incident_id"],
        )


if __name__ == "__main__":
    unittest.main()
