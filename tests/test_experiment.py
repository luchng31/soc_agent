from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from app_bare.experiment import (
    ExperimentError,
    REPO_ROOT,
    audit_summary,
    resolve_repo_path,
    run_experiment,
)

PILOT_REL = "experiments/manifests/pilot.json"
PILOT_PATH = REPO_ROOT / PILOT_REL
WRAPPER = REPO_ROOT / "scripts" / "run_experiment.sh"


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class ExperimentPilotTest(unittest.TestCase):
    def test_pilot_run_writes_artifacts_and_derived_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            out_dir = Path(temp_dir) / "runs"
            outcome = run_experiment(PILOT_REL, out_dir, run_id="pilot-unit")
            run_dir = out_dir / "pilot-unit"

            self.assertEqual(outcome.run_dir, run_dir)
            self.assertTrue((run_dir / "run.json").is_file())
            self.assertTrue((run_dir / "metrics.json").is_file())

            manifest = _read_json(PILOT_PATH)
            run_doc = _read_json(run_dir / "run.json")
            metrics = _read_json(run_dir / "metrics.json")
            self.assertEqual(metrics, outcome.metrics)

            records = {item["id"]: item for item in run_doc["scenarios"]}
            expected_claims = 0
            expected_audit_events = 0
            for spec in manifest["scenarios"]:
                scenario = _read_json(REPO_ROOT / spec["scenario_path"])
                expected_claims += len(scenario["claims"])

                audit_path = run_dir / spec["id"] / "audit.json"
                self.assertTrue(audit_path.is_file(), audit_path)
                audit = _read_json(audit_path)
                self.assertGreater(audit["event_count"], 0)
                self.assertEqual(audit["event_count"], len(audit["events"]))
                self.assertTrue(audit["chain_valid"])
                expected_audit_events += audit["event_count"]

                record = records[spec["id"]]
                self.assertTrue(record["passed"])
                for field in (
                    "run_id",
                    "case_id",
                    "alerts",
                    "evidence",
                    "claims",
                    "comparisons",
                    "case_status",
                    "evidence_snapshot_hash",
                ):
                    self.assertIn(field, record)
                self.assertEqual(record["alerts"], len(scenario["alerts"]))
                self.assertEqual(record["claims"], len(scenario["claims"]))
                self.assertEqual(
                    record["audit"]["event_count"], audit["event_count"]
                )
                self.assertEqual(
                    record["audit"]["chain_valid"], audit["chain_valid"]
                )
                self.assertEqual(
                    record["audit"]["head_hash"], audit["head_hash"]
                )
                self.assertEqual(record["event_count"], audit["event_count"])
                self.assertEqual(record["chain_valid"], audit["chain_valid"])
                self.assertEqual(record["head_hash"], audit["head_hash"])

            expected_scenarios = len(manifest["scenarios"])
            self.assertEqual(metrics["scenarios"], expected_scenarios)
            self.assertEqual(metrics["scenarios_passed"], expected_scenarios)
            self.assertEqual(metrics["claim_total"], expected_claims)
            self.assertEqual(metrics["claim_correct"], expected_claims)
            self.assertEqual(metrics["claim_accuracy"], 1.0)
            self.assertEqual(metrics["audit_events"], expected_audit_events)
            self.assertIs(metrics["chain_valid"], True)
            self.assertIs(metrics["passed"], True)
            self.assertIs(run_doc["passed"], True)
            self.assertEqual(len(run_doc["scenarios"]), expected_scenarios)

    def test_audit_summary_rejects_tampered_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            outcome = run_experiment(
                PILOT_REL, Path(temp_dir) / "runs", run_id="tamper-unit"
            )
            audit = _read_json(
                outcome.run_dir / "w3-phishing-lateral" / "audit.json"
            )
            events = audit["events"]
            valid = audit_summary(events)
            self.assertEqual(valid["event_count"], audit["event_count"])
            self.assertTrue(valid["chain_valid"])

            tampered = [dict(event) for event in events]
            tampered[1] = {
                **tampered[1],
                "payload": {**tampered[1]["payload"], "tampered": True},
            }
            result = audit_summary(tampered)
            self.assertEqual(result["event_count"], valid["event_count"])
            self.assertFalse(result["chain_valid"])

    def test_path_resolution_rejects_absolute_and_escape(self) -> None:
        self.assertEqual(resolve_repo_path(PILOT_REL), PILOT_PATH.resolve())
        with self.assertRaises(ExperimentError):
            resolve_repo_path("/etc/passwd")
        with self.assertRaises(ExperimentError):
            resolve_repo_path("../outside.json")

    def test_wrapper_runs_pilot_into_temp_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            out_dir = Path(temp_dir) / "runs"
            completed = subprocess.run(
                [
                    str(WRAPPER),
                    "--manifest",
                    PILOT_REL,
                    "--out",
                    str(out_dir),
                    "--run-id",
                    "wrapper-unit",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            run_dir = out_dir / "wrapper-unit"
            self.assertTrue((run_dir / "run.json").is_file())
            metrics = _read_json(run_dir / "metrics.json")
            self.assertIs(metrics["passed"], True)
            self.assertEqual(
                metrics["scenarios"], len(_read_json(PILOT_PATH)["scenarios"])
            )


if __name__ == "__main__":
    unittest.main()
