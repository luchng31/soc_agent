"""FP verdict-registry tests (裁决留痕式误报记忆).

Deterministic: no sleeps, no network; expiry is exercised via explicit frozen
``now`` datetimes passed into fp_registry functions, never by waiting.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path

from app_bare import actions, api_views, evidence, fp_registry, server as core
from app_bare.app import LocalHandler
from app_bare.auth import ANALYST_TOKEN, APPROVER_TOKEN
from app_bare.scenario_runner import run_scenario

BASE_DIR = Path(__file__).resolve().parents[1]
W4_SCENARIO = BASE_DIR / "scenarios" / "w4_excytin_38" / "scenario.json"


def _frozen(offset_seconds: int = 0) -> datetime:
    base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    return base + timedelta(seconds=offset_seconds)


class FPRegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        self.scenario = run_scenario(self.db_path, W4_SCENARIO)
        self.assertTrue(self.scenario["passed"])
        self.case_id = self.scenario["case_id"]
        self.snapshot = self.scenario["evidence_snapshot_hash"]
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), LocalHandler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.httpd.server_address
        self.base = f"http://{host}:{port}"
        self._saved_gate_env = os.environ.get("SOC_L1_MIN_PLATFORM_GROUPS")
        os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = "1"

    def tearDown(self) -> None:
        if self._saved_gate_env is None:
            os.environ.pop("SOC_L1_MIN_PLATFORM_GROUPS", None)
        else:
            os.environ["SOC_L1_MIN_PLATFORM_GROUPS"] = self._saved_gate_env
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
        core.DB_PATH = self.original_db
        self.tmp.cleanup()

    # ---------- helpers ----------

    def _request(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        *,
        token: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, dict]:
        data = None
        headers = {}
        bearer = ANALYST_TOKEN if token is None else token
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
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

    def _supported_claim_id(self) -> str:
        status, payload = self._request("GET", f"/v1/cases/{self.case_id}")
        self.assertEqual(status, 200, payload)
        for claim in payload["claims"]:
            if claim["status"] == "supported":
                return claim["claim_id"]
        self.fail("scenario has no supported claim")

    def _lower_claim_confidence(self, claim_id: str, value: float = 0.5) -> None:
        conn = core.connect()
        try:
            conn.execute(
                "UPDATE claims SET confidence = ? WHERE claim_id = ?",
                (value, claim_id),
            )
            conn.commit()
        finally:
            conn.close()

    def _primary_alert(self) -> dict:
        conn = core.connect()
        try:
            row = conn.execute(
                "SELECT source, source_type, rule_id, title, severity, "
                "observed_at, payload FROM alerts WHERE case_id = ? "
                "ORDER BY ingested_at ASC, id ASC LIMIT 1",
                (self.case_id,),
            ).fetchone()
            self.assertIsNotNone(row, "case has no primary alert")
            entities = json.loads(row["payload"])["entities"]
            alert = {
                "source": row["source"],
                "source_type": row["source_type"],
                "rule_id": row["rule_id"],
                "title": row["title"],
                "severity": row["severity"],
                "observed_at": row["observed_at"],
                "entities": entities,
            }
            return alert
        finally:
            conn.close()

    def _ingest_case(self, alert: dict, dedup_key: str) -> dict:
        alert_id = str(uuid.uuid4())
        body = {
            **alert,
            "alert_id": alert_id,
            "raw_ref": f"test://{dedup_key}",
            "dedup_key": dedup_key,
            "labels": {},
            "taint": "untrusted",
        }
        status, payload = self._request("POST", "/v1/alerts", body)
        self.assertEqual(status, 202, payload)
        self.assertFalse(payload["deduplicated"])
        return {"case_id": payload["case_id"], "alert_id": alert_id}

    def _propose_l2(self, case_id: str, claim_id: str, requested_by: str, key: str) -> dict:
        conn = core.connect()
        try:
            item = actions.propose_action(
                conn,
                case_id,
                {
                    "claim_id": claim_id,
                    "action_type": "isolate_host",
                    "risk_tier": "L2",
                    "target": {"type": "host", "value": "vnevado-win10e"},
                    "params": {"test": True},
                    "rollback_plan": {
                        "action": "release_host",
                        "estimated_seconds": 5,
                    },
                    "requested_by": requested_by,
                    "idempotency_key": key,
                },
                trace_id="fp-test",
            )
            return item
        finally:
            conn.close()

    def _propose_l1_agent(self, case_id: str, claim_id: str, key: str) -> dict:
        conn = core.connect()
        try:
            item = actions.propose_action(
                conn,
                case_id,
                {
                    "claim_id": claim_id,
                    "action_type": "block_ip",
                    "risk_tier": "L1",
                    "target": {"type": "ip", "value": "203.0.113.9"},
                    "params": {"test": True},
                    "rollback_plan": {"action": "unblock_ip", "estimated_seconds": 5},
                    "requested_by": "agent:responder",
                    "idempotency_key": key,
                },
                trace_id="fp-test",
            )
            return item
        finally:
            conn.close()

    def _reject_with_registration(self, ttl: int = 3600) -> dict:
        """HTTP reject of one L2 proposal; returns the approve response."""
        claim_id = self._supported_claim_id()
        self._lower_claim_confidence(claim_id)
        propose_status, propose_payload = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            {
                "claim_id": claim_id,
                "action_type": "isolate_host",
                "risk_tier": "L2",
                "target": {"type": "host", "value": "vnevado-win10e"},
                "params": {"test": True},
                "rollback_plan": {
                    "action": "release_host",
                    "estimated_seconds": 5,
                },
                "idempotency_key": "fp-attach-" + uuid.uuid4().hex[:8],
            },
        )
        self.assertEqual(propose_status, 201, propose_payload)
        self.assertEqual(propose_payload["status"], "pending_approval")
        action_id = propose_payload["action_id"]
        status, payload = self._request(
            "POST",
            f"/v1/actions/{action_id}/approve",
            {
                "decision": "rejected",
                "reason": "人工复核：业务自测代码规范问题，非真实攻击",
                "evidence_snapshot_hash": self.snapshot,
                "false_positive_registration": {"ttl_seconds": ttl},
            },
            token=APPROVER_TOKEN,
        )
        self.assertEqual(status, 200, payload)
        return payload

    # ---------- tests ----------

    def test_01_registration_lifecycle_artifacts(self) -> None:
        payload = self._reject_with_registration(ttl=3600)
        self.assertIn("false_positive_verdict_id", payload)
        verdict_id = payload["false_positive_verdict_id"]
        self.assertEqual(payload["approval"]["decision"], "rejected")

        conn = core.connect()
        try:
            verdict = conn.execute(
                "SELECT * FROM fp_verdicts WHERE verdict_id = ?", (verdict_id,)
            ).fetchone()
            self.assertIsNotNone(verdict)
            self.assertEqual(verdict["case_id"], self.case_id)
            self.assertTrue(verdict["fingerprint_hash"].startswith("sha256:"))
            self.assertIsNone(verdict["revoked_at"])

            evidence_row = conn.execute(
                "SELECT * FROM evidence WHERE evidence_id = ?",
                (verdict["evidence_id"],),
            ).fetchone()
            self.assertIsNotNone(evidence_row)
            self.assertEqual(evidence_row["source_type"], "analyst_verdict")
            self.assertEqual(evidence_row["source_group"], "analyst")
            self.assertEqual(evidence_row["source"], "human:approver")
            self.assertEqual(evidence_row["trust"], "trusted")
            self.assertTrue(evidence_row["summary"].startswith("误报裁决"))

            event_types = [
                row["event_type"]
                for row in conn.execute(
                    "SELECT event_type FROM audit_events WHERE case_id = ?",
                    (self.case_id,),
                ).fetchall()
            ]
            self.assertIn("fp.verdict_registered", event_types)
            self.assertIn("approval.recorded", event_types)

            chain = api_views.audit_verification(conn, self.case_id)
            self.assertTrue(chain["valid"], chain)
        finally:
            conn.close()

    def test_02_replay_same_approval_is_idempotent(self) -> None:
        claim_id = self._supported_claim_id()
        self._lower_claim_confidence(claim_id)
        conn = core.connect()
        try:
            item = actions.propose_action(
                conn,
                self.case_id,
                {
                    "claim_id": claim_id,
                    "action_type": "isolate_host",
                    "risk_tier": "L2",
                    "target": {"type": "host", "value": "vnevado-win10e"},
                    "params": {"test": True},
                    "rollback_plan": {"action": "release_host"},
                    "requested_by": "user:analyst",
                    "idempotency_key": "unit-fp-replay1",
                },
                trace_id="fp-test",
            )
            self.assertEqual(item["status"], "pending_approval")
            approval = actions.approve_action(
                conn,
                item["action_id"],
                "user:approver",
                "rejected",
                self.snapshot,
                reason="误报：非攻击",
                trace_id="fp-test",
                now=_frozen(0),
            )
            approval_id = approval["approval"]["approval_id"]
            first = fp_registry.register_false_positive(
                conn,
                self.case_id,
                item["action_id"],
                approval_id,
                "user:approver",
                "误报：非攻击",
                3600,
                decided_at=approval["approval"]["decided_at"],
                trace_id="fp-test",
                now=_frozen(0),
            )
            second = fp_registry.register_false_positive(
                conn,
                self.case_id,
                item["action_id"],
                approval_id,
                "user:approver",
                "误报：非攻击",
                3600,
                decided_at=approval["approval"]["decided_at"],
                trace_id="fp-test",
                now=_frozen(0),
            )
            self.assertFalse(first["reused"])
            self.assertTrue(second["reused"])
            self.assertEqual(first["verdict_id"], second["verdict_id"])
            with self.assertRaises(fp_registry.FPRegistryError):
                fp_registry.register_false_positive(
                    conn,
                    self.case_id,
                    item["action_id"],
                    approval_id,
                    "user:approver",
                    "误报：非攻击",
                    120,
                    decided_at=approval["approval"]["decided_at"],
                    trace_id="fp-test",
                    now=_frozen(0),
                )
        finally:
            conn.close()

    def test_03_cross_case_hit_materializes_supported_claim_and_guards(self) -> None:
        self._reject_with_registration(ttl=3600)
        primary = self._primary_alert()
        mirror = self._ingest_case(primary, dedup_key="fp-mirror-0001")
        case_b = mirror["case_id"]
        self.assertNotEqual(case_b, self.case_id)

        status, payload = self._request("POST", f"/v1/cases/{case_b}/fp-check", {})
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["hit"])
        self.assertEqual(payload["claim"]["status"], "supported")
        claim_id = payload["claim"]["claim_id"]

        conn = core.connect()
        try:
            link = conn.execute(
                "SELECT verdict_id FROM fp_claims WHERE case_id = ?", (case_b,)
            ).fetchone()
            self.assertIsNotNone(link)
            self.assertEqual(link["verdict_id"], payload["verdict_id"])
            # Bare ingest never sets cases.evidence_snapshot_hash; mirror the
            # first investigation snapshot pass before proposing actions.
            evidence.update_case_snapshot(conn, case_b, "fp-test")
        finally:
            conn.close()

        agent_item = self._propose_l2(
            case_b, claim_id, requested_by="agent:responder", key="fp-agent-0001"
        )
        self.assertEqual(agent_item["status"], "blocked_by_policy")
        self.assertEqual(
            agent_item["policy"]["reason"], "known_false_positive_active"
        )

        human_item = self._propose_l2(
            case_b, claim_id, requested_by="user:analyst", key="fp-human-0001"
        )
        self.assertEqual(human_item["status"], "pending_approval")

    def test_04_ttl_expiry_disables_hit(self) -> None:
        self._reject_with_registration(ttl=60)
        primary = self._primary_alert()
        mirror = self._ingest_case(primary, dedup_key="fp-expire-0001")
        case_b = mirror["case_id"]
        conn = core.connect()
        try:
            verdict_row = conn.execute(
                "SELECT * FROM fp_verdicts WHERE case_id = ?", (self.case_id,)
            ).fetchone()
            self.assertIsNotNone(verdict_row)
            expired = evidence.parse_iso(verdict_row["expires_at"]) + timedelta(
                seconds=10
            )
            result = fp_registry.check_case(conn, case_b, trace_id="fp-test", now=expired)
            self.assertFalse(result["hit"])
            claims = conn.execute(
                "SELECT COUNT(*) AS n FROM fp_claims WHERE case_id = ?", (case_b,)
            ).fetchone()
            self.assertEqual(claims["n"], 0)
            self.assertFalse(fp_registry.has_active_fp(conn, case_b, now=expired))
            event_types = [
                row["event_type"]
                for row in conn.execute(
                    "SELECT event_type FROM audit_events WHERE case_id = ?", (case_b,)
                ).fetchall()
            ]
            self.assertIn("fp.check", event_types)
            check_payload = json.loads(
                conn.execute(
                    "SELECT payload FROM audit_events WHERE case_id = ? AND "
                    "event_type = 'fp.check' ORDER BY event_seq DESC LIMIT 1",
                    (case_b,),
                ).fetchone()["payload"]
            )
            self.assertFalse(check_payload["hit"])
        finally:
            conn.close()

    def test_05_feature_change_never_matches(self) -> None:
        self._reject_with_registration(ttl=3600)
        primary = self._primary_alert()
        host_entity = next(e for e in primary["entities"] if e["type"] == "host")

        different_ip = {
            **primary,
            "entities": [
                {**host_entity, "value": "win10e-mirror-01"},
                *[e for e in primary["entities"] if e is not host_entity],
            ],
        }
        variant_one = self._ingest_case(different_ip, dedup_key="fp-variant-0001")
        status, payload = self._request(
            "POST", f"/v1/cases/{variant_one['case_id']}/fp-check", {}
        )
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["hit"])

        different_rule = {
            **primary,
            "rule_id": "not-the-same-rule-" + uuid.uuid4().hex[:6],
        }
        variant_two = self._ingest_case(different_rule, dedup_key="fp-variant-0002")
        status, payload = self._request(
            "POST", f"/v1/cases/{variant_two['case_id']}/fp-check", {}
        )
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["hit"])

    def test_06_own_registration_never_matches_itself(self) -> None:
        self._reject_with_registration(ttl=3600)
        conn = core.connect()
        try:
            result = fp_registry.check_case(
                conn, self.case_id, trace_id="fp-test", now=_frozen(30)
            )
            self.assertFalse(result["hit"])
            links = conn.execute(
                "SELECT COUNT(*) AS n FROM fp_claims WHERE case_id = ?",
                (self.case_id,),
            ).fetchone()
            self.assertEqual(links["n"], 0)
        finally:
            conn.close()

    def test_07_revoke_kills_future_hits(self) -> None:
        payload = self._reject_with_registration(ttl=3600)
        verdict_id = payload["false_positive_verdict_id"]
        primary = self._primary_alert()
        mirror = self._ingest_case(primary, dedup_key="fp-revoke-0001")
        case_b = mirror["case_id"]

        analyst_status, _ = self._request(
            "POST",
            f"/v1/fp/{verdict_id}/revoke",
            {"reason": "escalation"},
        )
        self.assertEqual(analyst_status, 403)

        status, revoke_payload = self._request(
            "POST",
            f"/v1/fp/{verdict_id}/revoke",
            {"reason": "复核推翻：特征无关"},
            token=APPROVER_TOKEN,
        )
        self.assertEqual(status, 200, revoke_payload)
        self.assertIsNotNone(revoke_payload["verdict"]["revoked_at"])

        conn = core.connect()
        try:
            event_types = [
                row["event_type"]
                for row in conn.execute(
                    "SELECT event_type FROM audit_events WHERE case_id = ?",
                    (self.case_id,),
                ).fetchall()
            ]
            self.assertIn("fp.verdict_revoked", event_types)
        finally:
            conn.close()

        status, payload = self._request("POST", f"/v1/cases/{case_b}/fp-check", {})
        self.assertEqual(status, 200, payload)
        self.assertFalse(payload["hit"])

    def test_08_analyst_cannot_reach_registration(self) -> None:
        claim_id = self._supported_claim_id()
        propose_status, propose_payload = self._request(
            "POST",
            f"/v1/cases/{self.case_id}/actions",
            {
                "claim_id": claim_id,
                "action_type": "isolate_host",
                "risk_tier": "L2",
                "target": {"type": "host", "value": "vnevado-win10e"},
                "params": {"test": True},
                "idempotency_key": "fp-role-00001",
            },
        )
        self.assertEqual(propose_status, 201, propose_payload)
        action_id = propose_payload["action_id"]
        status, _ = self._request(
            "POST",
            f"/v1/actions/{action_id}/approve",
            {
                "decision": "rejected",
                "reason": "误报",
                "evidence_snapshot_hash": self.snapshot,
                "false_positive_registration": {"ttl_seconds": 3600},
            },
        )
        self.assertEqual(status, 403)
        conn = core.connect()
        try:
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM fp_verdicts"
            ).fetchone()
            self.assertEqual(count["n"], 0)
        finally:
            conn.close()

    def test_09_audit_chain_survives_feature(self) -> None:
        self._reject_with_registration(ttl=3600)
        primary = self._primary_alert()
        mirror = self._ingest_case(primary, dedup_key="fp-chain-0001")
        status, payload = self._request("POST", f"/v1/cases/{mirror['case_id']}/fp-check", {})
        self.assertEqual(status, 200, payload)
        self.assertTrue(payload["hit"])
        conn = core.connect()
        try:
            for case_id in (self.case_id, mirror["case_id"]):
                chain = api_views.audit_verification(conn, case_id)
                self.assertTrue(chain["valid"], chain)
        finally:
            conn.close()

    def test_10_non_fp_agent_propose_still_auto_approves(self) -> None:
        claim_id = self._supported_claim_id()
        item = self._propose_l1_agent(self.case_id, claim_id, key="fp-l1-auto001")
        self.assertEqual(item["status"], "approved")
        self.assertTrue(item["policy"]["allow"])
        conn = core.connect()
        try:
            self.assertFalse(fp_registry.has_active_fp(conn, self.case_id, now=_frozen(0)))
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
