"""Contract tests for P0 case operations: owner, SLA, tags, comments, RBAC."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
import uuid
from dataclasses import replace
from pathlib import Path

FASTAPI_AVAILABLE = (
    importlib.util.find_spec("fastapi") is not None
    and importlib.util.find_spec("httpx") is not None
)


def _alert_payload() -> dict:
    return {
        "alert_id": str(uuid.uuid4()),
        "source": "case-ops-tests",
        "source_type": "edr",
        "rule_id": "ops-001",
        "title": "Suspicious process",
        "description": "Case ops fixture",
        "severity": "high",
        "observed_at": "2026-11-13T08:00:00Z",
        "entities": [{"type": "host", "value": "ops-host-01", "role": "victim"}],
        "raw_ref": "test://case-ops",
        "dedup_key": f"ops:{uuid.uuid4()}",
        "labels": {"origin": "case-ops-test"},
        "taint": "untrusted",
    }


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI/httpx are not installed")
class CaseOpsApiTest(unittest.TestCase):
    def setUp(self) -> None:
        from fastapi.testclient import TestClient

        from app_w6.config import load_settings
        from app_w6.main import create_app

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        settings = replace(
            load_settings(),
            db_url="",
            db_path=str(Path(self.tmp.name) / "case-ops.db"),
            auth_mode="static",
            neo4j_enabled=False,
            redis_enabled=False,
            minio_enabled=False,
            opa_enabled=False,
            auto_investigation=False,
            seed_demo=False,
            cors_origins=(),
            llm_api_key="test-key",
            llm_model="fake-model",
        )
        self.client = TestClient(create_app(settings))
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)
        self.analyst = {"Authorization": "Bearer bare-analyst-alpha7"}
        self.approver = {"Authorization": "Bearer bare-approver-beta3"}
        self.service = {"Authorization": "Bearer bare-service-delta4"}

    def _create_case(self) -> str:
        response = self.client.post(
            "/v1/alerts", json=_alert_payload(), headers=self.analyst
        )
        self.assertEqual(response.status_code, 202, response.text)
        return response.json()["case_id"]

    def test_assign_sla_tags_and_filters(self) -> None:
        case_id = self._create_case()
        response = self.client.patch(
            f"/v1/cases/{case_id}",
            json={
                "assignee": "user:analyst",
                "sla_due_at": "2020-01-01T00:00:00Z",
                "tags": ["p1", "edr", "p1"],
            },
            headers=self.analyst,
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["assignee"], "user:analyst")
        self.assertEqual(body["sla_due_at"], "2020-01-01T00:00:00Z")
        self.assertEqual(body["tags"], ["edr", "p1"])

        case = self.client.get(f"/v1/cases/{case_id}", headers=self.analyst)
        self.assertEqual(case.status_code, 200, case.text)
        self.assertEqual(case.json()["assignee"], "user:analyst")
        self.assertEqual(case.json()["tags"], ["edr", "p1"])

        assigned = self.client.get(
            "/v1/cases",
            params={"assignee": "user:analyst"},
            headers=self.analyst,
        )
        self.assertEqual(assigned.status_code, 200, assigned.text)
        self.assertEqual(len(assigned.json()["items"]), 1)

        unassigned = self.client.get(
            "/v1/cases", params={"unassigned": True}, headers=self.analyst
        )
        self.assertEqual(unassigned.status_code, 200, unassigned.text)
        self.assertEqual(unassigned.json()["items"], [])

        breached = self.client.get(
            "/v1/cases", params={"sla": "breached"}, headers=self.analyst
        )
        self.assertEqual(breached.status_code, 200, breached.text)
        self.assertEqual(len(breached.json()["items"]), 1)

        cleared = self.client.patch(
            f"/v1/cases/{case_id}",
            json={"assignee": None, "tags": []},
            headers=self.analyst,
        )
        self.assertEqual(cleared.status_code, 200, cleared.text)
        self.assertIsNone(cleared.json()["assignee"])
        self.assertEqual(cleared.json()["tags"], [])

    def test_comments_are_audited(self) -> None:
        case_id = self._create_case()
        response = self.client.post(
            f"/v1/cases/{case_id}/comments",
            json={"body": "  checking the process tree  "},
            headers=self.analyst,
        )
        self.assertEqual(response.status_code, 201, response.text)
        comment = response.json()
        self.assertEqual(comment["author"], "user:analyst")
        self.assertEqual(comment["body"], "checking the process tree")

        listing = self.client.get(
            f"/v1/cases/{case_id}/comments", headers=self.analyst
        )
        self.assertEqual(listing.status_code, 200, listing.text)
        self.assertEqual(len(listing.json()["items"]), 1)
        self.assertEqual(
            listing.json()["items"][0]["comment_id"], comment["comment_id"]
        )

        audit = self.client.get(
            f"/v1/cases/{case_id}/audit/verify", headers=self.analyst
        )
        self.assertEqual(audit.status_code, 200, audit.text)
        self.assertTrue(audit.json()["valid"])

    def test_rbac_boundaries(self) -> None:
        case_id = self._create_case()
        denied = self.client.patch(
            f"/v1/cases/{case_id}",
            json={"assignee": "user:approver"},
            headers=self.approver,
        )
        self.assertEqual(denied.status_code, 403, denied.text)

        approver_comment = self.client.post(
            f"/v1/cases/{case_id}/comments",
            json={"body": "approver note"},
            headers=self.approver,
        )
        self.assertEqual(approver_comment.status_code, 201, approver_comment.text)

        service_comment = self.client.post(
            f"/v1/cases/{case_id}/comments",
            json={"body": "service note"},
            headers=self.service,
        )
        self.assertEqual(service_comment.status_code, 201, service_comment.text)

        analyst_me = self.client.get("/v1/me", headers=self.analyst)
        self.assertEqual(analyst_me.status_code, 200, analyst_me.text)
        self.assertIn("case:assign", analyst_me.json()["permissions"])

        approver_me = self.client.get("/v1/me", headers=self.approver)
        self.assertEqual(approver_me.status_code, 200, approver_me.text)
        self.assertNotIn("case:assign", approver_me.json()["permissions"])

    def test_validation_and_not_found(self) -> None:
        case_id = self._create_case()
        bad_sla = self.client.patch(
            f"/v1/cases/{case_id}",
            json={"sla_due_at": "not-a-date"},
            headers=self.analyst,
        )
        self.assertEqual(bad_sla.status_code, 400, bad_sla.text)

        too_many_tags = self.client.patch(
            f"/v1/cases/{case_id}",
            json={"tags": [f"t{index}" for index in range(21)]},
            headers=self.analyst,
        )
        self.assertEqual(too_many_tags.status_code, 400, too_many_tags.text)

        empty_comment = self.client.post(
            f"/v1/cases/{case_id}/comments",
            json={"body": "   "},
            headers=self.analyst,
        )
        self.assertEqual(empty_comment.status_code, 400, empty_comment.text)

        missing = self.client.patch(
            f"/v1/cases/{uuid.uuid4()}",
            json={"assignee": "user:analyst"},
            headers=self.analyst,
        )
        self.assertEqual(missing.status_code, 404, missing.text)


if __name__ == "__main__":
    unittest.main()
