"""HTTP tests for the opt-in firewall executor.

Every test drives the real local HTTP handler against a throw-away SQLite
database and a fake firewall binary.  The fake appends its argv to a result
file, so the assertions read exactly what the executor tried to run.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app_bare import server as core
from app_bare.app import LocalHandler
from app_bare.auth import ANALYST_TOKEN
from app_bare.scenario_runner import run_scenario

W4_SCENARIO = BASE_DIR / "scenarios" / "w4_excytin_38" / "scenario.json"

SHIM_SOURCE = """#!/usr/bin/env python3
import json
import os
import sys

with open(os.environ["SHIM_RESULT"], "a", encoding="utf-8") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\\n")
raise SystemExit(int(os.environ.get("SHIM_EXIT", "0")))
"""

ENV_KEYS = (
    "SOC_FIREWALL_MODE",
    "SOC_FIREWALL_BIN",
    "SOC_FIREWALL_BAN_TTL_SECONDS",
    "SHIM_RESULT",
    "SHIM_EXIT",
)


class FirewallHttpTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        scenario = run_scenario(self.db_path, W4_SCENARIO)
        self.assertTrue(scenario["passed"])
        self.case_id = scenario["case_id"]

        self.env_backup = {key: os.environ.get(key) for key in ENV_KEYS}
        for key in ENV_KEYS:
            os.environ.pop(key, None)
        self.env_backup["SOC_L1_MIN_PLATFORM_GROUPS"] = os.environ.get(
            "SOC_L1_MIN_PLATFORM_GROUPS"
        )
        os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = "1"
        self.addCleanup(self._restore_env)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.httpd.server_address
        self.base = f"http://{host}:{port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    def _restore_env(self) -> None:
        for key, value in self.env_backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    # ---------- helpers ----------

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict]:
        data = None
        headers = {"Authorization": f"Bearer {ANALYST_TOKEN}"}
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        request = urllib.request.Request(
            self.base + path,
            data=data,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def _install_shim(self) -> Path:
        shim = Path(self.tmp.name) / "fake_firewall.py"
        shim.write_text(SHIM_SOURCE, encoding="utf-8")
        shim.chmod(0o755)
        result_file = Path(self.tmp.name) / "firewall-argv.jsonl"
        os.environ["SOC_FIREWALL_BIN"] = str(shim)
        os.environ["SHIM_RESULT"] = str(result_file)
        os.environ["SHIM_EXIT"] = "0"
        return result_file

    def _set_mode(self, mode: str, ttl: str = "0") -> None:
        os.environ["SOC_FIREWALL_MODE"] = mode
        os.environ["SOC_FIREWALL_BAN_TTL_SECONDS"] = ttl

    def _propose(self, target_value: str = "198.51.100.45") -> dict:
        case_status, case = self._request("GET", f"/v1/cases/{self.case_id}")
        self.assertEqual(case_status, 200, case)
        claim_id = None
        for claim in case["claims"]:
            if "process injection" in claim["text"]:
                claim_id = claim["claim_id"]
                break
        self.assertIsNotNone(claim_id)
        body = {
            "claim_id": claim_id,
            "action_type": "block_ip",
            "risk_tier": "L1",
            "target": {"type": "ip", "value": target_value},
            "params": {"test": True},
            "rollback_plan": {
                "action": "undo_block_ip",
                "params": {"target": target_value},
                "estimated_seconds": 2,
            },
            "idempotency_key": uuid.uuid4().hex,
        }
        status, action = self._request(
            "POST", f"/v1/cases/{self.case_id}/actions", body
        )
        self.assertEqual(status, 201, action)
        self.assertEqual(action["status"], "approved")
        return action

    def _execute(self, action_id: str) -> tuple[int, dict]:
        return self._request(
            "POST",
            f"/v1/actions/{action_id}/execute",
            {"dry_run": False},
            idempotency_key=uuid.uuid4().hex,
        )

    def _rollback(self, action_id: str, key: str | None = None) -> tuple[int, dict]:
        return self._request(
            "POST",
            f"/v1/actions/{action_id}/rollback",
            {"reason": "firewall test"},
            idempotency_key=key or uuid.uuid4().hex,
        )

    def _events(self) -> list[dict]:
        status, payload = self._request("GET", f"/v1/cases/{self.case_id}/audit")
        self.assertEqual(status, 200, payload)
        return payload["items"]

    def _events_of(self, event_type: str) -> list[dict]:
        return [event for event in self._events() if event["event_type"] == event_type]

    def _argv(self, result_file: Path) -> list[list[str]]:
        if not result_file.exists():
            return []
        return [
            json.loads(line)
            for line in result_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def _wait_until(self, predicate, timeout: float = 8.0) -> bool:
        # Time itself is the behaviour under test here (TTL timer), so this is
        # a bounded wait on the observable signal rather than a fixed sleep.
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.05)
        return predicate()

    # ---------- cases ----------

    def test_simulated_mode_makes_no_firewall_call(self) -> None:
        result_file = self._install_shim()
        action = self._propose()

        status, executed = self._execute(action["action_id"])
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "executed")
        self.assertFalse(result_file.exists())

    def test_iptables_mode_inserts_action_keyed_drop_rule(self) -> None:
        self._set_mode("iptables")
        result_file = self._install_shim()
        action = self._propose()

        status, executed = self._execute(action["action_id"])
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "executed")

        argv = self._argv(result_file)
        self.assertEqual(len(argv), 1, argv)
        self.assertEqual(argv[0][0:3], ["-I", "INPUT", "-s"])
        self.assertEqual(argv[0][3], "198.51.100.45")
        marker = "soc-agent:" + action["action_id"][:8]
        self.assertIn(marker, argv[0])
        self.assertIn("DROP", argv[0])

        event = self._events_of("action.actuated")[0]
        self.assertEqual(event["payload"]["mode"], "iptables")
        self.assertEqual(event["payload"]["action_id"], action["action_id"])
        self.assertEqual(event["payload"]["ip"], "198.51.100.45")
        self.assertEqual(event["payload"]["command"][1:], argv[0])

    def test_rollback_removes_the_same_action_keyed_rule(self) -> None:
        self._set_mode("iptables")
        result_file = self._install_shim()
        action = self._propose()

        status, executed = self._execute(action["action_id"])
        self.assertEqual(status, 200, executed)
        status, rolled = self._rollback(action["action_id"])
        self.assertEqual(status, 200, rolled)
        self.assertEqual(rolled["status"], "rolled_back")

        argv = self._argv(result_file)
        self.assertEqual(len(argv), 2, argv)
        self.assertEqual(argv[0][0:2], ["-I", "INPUT"])
        self.assertEqual(argv[1][0:3], ["-D", "INPUT", "-s"])
        self.assertEqual(argv[1][3], "198.51.100.45")
        marker = "soc-agent:" + action["action_id"][:8]
        self.assertIn(marker, argv[1])
        self.assertEqual(argv[0][-1], argv[1][-1])

    def test_dry_run_audits_command_without_calling_binary(self) -> None:
        self._set_mode("dry-run")
        result_file = self._install_shim()
        action = self._propose()

        status, executed = self._execute(action["action_id"])
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "executed")
        self.assertFalse(result_file.exists())

        event = self._events_of("action.actuated")[0]
        self.assertEqual(event["payload"]["mode"], "dry-run")
        command = event["payload"]["command"]
        self.assertEqual(command[1:3], ["-I", "INPUT"])
        self.assertEqual(command[3], "-s")
        self.assertEqual(command[4], "198.51.100.45")
        self.assertIn("soc-agent:" + action["action_id"][:8], command)

    def test_failed_binary_marks_action_failed_and_audits(self) -> None:
        self._set_mode("iptables")
        result_file = self._install_shim()
        os.environ["SHIM_EXIT"] = "1"
        action = self._propose()

        status, executed = self._execute(action["action_id"])
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "failed")
        self.assertIn("exit_1", executed["error"])

        self.assertEqual(len(self._argv(result_file)), 1)
        event = self._events_of("action.actuated_failed")[0]
        self.assertEqual(event["payload"]["mode"], "iptables")
        self.assertEqual(event["payload"]["action_id"], action["action_id"])
        self.assertIn("exit_1", event["payload"]["error"])

    def test_invalid_ip_fails_before_touching_the_binary(self) -> None:
        self._set_mode("iptables")
        result_file = self._install_shim()
        action = self._propose("not-an-ip")

        status, executed = self._execute(action["action_id"])
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "failed")
        self.assertIn("invalid_ip", executed["error"])
        self.assertFalse(result_file.exists())

        event = self._events_of("action.actuated_failed")[0]
        self.assertIn("invalid_ip", event["payload"]["error"])

    def test_ttl_timer_removes_rule_and_audits_expiry(self) -> None:
        self._set_mode("iptables", ttl="1")
        result_file = self._install_shim()
        action = self._propose()

        status, executed = self._execute(action["action_id"])
        self.assertEqual(status, 200, executed)
        self.assertEqual(executed["status"], "executed")

        self.assertTrue(
            self._wait_until(lambda: len(self._argv(result_file)) >= 2)
        )
        argv = self._argv(result_file)
        self.assertEqual(argv[1][0:3], ["-D", "INPUT", "-s"])
        self.assertEqual(argv[1][3], "198.51.100.45")
        self.assertEqual(argv[0][-1], argv[1][-1])

        self.assertTrue(
            self._wait_until(
                lambda: any(
                    event["payload"].get("note") == "ttl_expired"
                    for event in self._events_of("action.actuated")
                )
            )
        )
        expiry = [
            event
            for event in self._events_of("action.actuated")
            if event["payload"].get("note") == "ttl_expired"
        ][0]
        self.assertEqual(expiry["actor"], "service:firewall")
        self.assertEqual(expiry["payload"]["action_id"], action["action_id"])


if __name__ == "__main__":
    unittest.main()
