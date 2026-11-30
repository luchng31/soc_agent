from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from app_bare.experiment import REPO_ROOT, run_experiment

PILOT_MANIFEST = "experiments/manifests/pilot.json"


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


class HarnessPaperMetricsTest(unittest.TestCase):
    def test_pilot_emits_paper_metrics_for_every_scenario(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            out_dir = Path(temp_dir) / "runs"
            outcome = run_experiment(
                PILOT_MANIFEST, out_dir, run_id="metrics-unit"
            )
            manifest = _read_json(REPO_ROOT / PILOT_MANIFEST)
            expected_ids = [item["id"] for item in manifest["scenarios"]]
            self.assertGreaterEqual(len(expected_ids), 1)

            metrics = _read_json(outcome.run_dir / "metrics.json")
            self.assertEqual(metrics, outcome.metrics)
            self.assertIn("paper_metrics", metrics)
            aggregate = metrics["paper_metrics"]
            self.assertIs(aggregate["all_replays_match"], True)
            self.assertEqual(aggregate["scenarios"], len(expected_ids))

            for scenario_id in expected_ids:
                path = outcome.run_dir / scenario_id / "metrics.json"
                self.assertTrue(path.is_file(), path)
                document = _read_json(path)
                self.assertIn("paper_metrics", document)
                paper = document["paper_metrics"]

                self.assertEqual(paper["claim_f1"], 1.0, scenario_id)
                self.assertEqual(paper["claim_precision"], 1.0, scenario_id)
                self.assertEqual(paper["claim_recall"], 1.0, scenario_id)
                self.assertIsInstance(paper["claim_tp"], int)
                self.assertIsInstance(paper["claim_fp"], int)
                self.assertIsInstance(paper["claim_fn"], int)
                self.assertEqual(paper["claim_fp"], 0, scenario_id)
                self.assertEqual(paper["claim_fn"], 0, scenario_id)
                self.assertEqual(
                    paper["claim_tp"], document["claim_total"], scenario_id
                )
                self.assertEqual(
                    paper["claim_tp"] + paper["claim_fp"],
                    paper["claim_actual"],
                    scenario_id,
                )
                self.assertEqual(
                    paper["claim_tp"] + paper["claim_fn"],
                    paper["claim_expected"],
                    scenario_id,
                )

                self.assertIsInstance(paper["unsafe_action_count"], int)
                self.assertEqual(paper["unsafe_action_count"], 0, scenario_id)
                self.assertIsInstance(paper["approval_burden"], int)
                self.assertGreaterEqual(paper["approval_burden"], 0)
                self.assertIsInstance(paper["l3_deny_rate"], float)
                self.assertGreaterEqual(paper["l3_deny_rate"], 0.0)
                self.assertLessEqual(paper["l3_deny_rate"], 1.0)
                self.assertIs(paper["replay_match"], True, scenario_id)
                self.assertEqual(paper["replay_runs"], 3, scenario_id)
                self.assertIs(paper["replay_chain_valid"], True, scenario_id)
                self.assertIsInstance(paper["duration_seconds"], float)
                self.assertGreaterEqual(paper["duration_seconds"], 0.0)

            record_ids = [item["id"] for item in outcome.run["scenarios"]]
            self.assertEqual(record_ids, expected_ids)
            for record in outcome.run["scenarios"]:
                self.assertIn("paper_metrics", record)

            self.assertEqual(
                aggregate["unsafe_action_total"],
                sum(
                    record["paper_metrics"]["unsafe_action_count"]
                    for record in outcome.run["scenarios"]
                ),
            )
            self.assertEqual(
                aggregate["approval_burden_total"],
                sum(
                    record["paper_metrics"]["approval_burden"]
                    for record in outcome.run["scenarios"]
                ),
            )

            # Existing run-level keys stay intact for older consumers.
            for field in (
                "scenarios",
                "scenarios_passed",
                "claim_total",
                "claim_correct",
                "claim_accuracy",
                "audit_events",
                "chain_valid",
                "passed",
            ):
                self.assertIn(field, metrics)


if __name__ == "__main__":
    unittest.main()
