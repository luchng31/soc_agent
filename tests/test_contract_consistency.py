"""Contract consistency test for enum domains.

This is a parity snapshot, not an aspiration: it asserts that the enum sets
currently shipped in the OpenAPI contract, JSON schemas, SQLite DDL, Python
constants and Rego tier checks agree.  It is importable (not just a subprocess
wrapper) so CI and future contract checks can reuse ``run_check``.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from scripts.check_enums import format_table, report_to_dict, run_check


class ContractConsistencyTest(unittest.TestCase):
    def test_all_enums_consistent(self) -> None:
        report = run_check()
        self.assertTrue(
            report.consistent,
            "Enum contract mismatch across API/Schema/SQL/Python/Rego "
            "(see docs/设计评审清单.md section 4):\n"
            + format_table(report),
        )

    def test_json_report_is_serializable(self) -> None:
        report = run_check()
        payload = json.loads(json.dumps(report_to_dict(report), ensure_ascii=False))
        self.assertEqual(payload["consistent"], report.consistent)
        self.assertIn("enums", payload)
        self.assertEqual(payload["summary"]["enum_count"], len(report.enums))


if __name__ == "__main__":
    unittest.main()
