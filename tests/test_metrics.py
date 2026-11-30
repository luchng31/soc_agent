"""Runtime metrics and identity endpoint tests."""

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
LANGGRAPH_AVAILABLE = importlib.util.find_spec("langgraph") is not None
try:
    from fake_llm import FakeLlm
except ImportError:  # pragma: no cover - only when agent deps are absent
    FakeLlm = None


def _alert_payload() -> dict:
    return {
        "alert_id": str(uuid.uuid4()),
        "source": "metrics-tests",
        "source_type": "edr",
        "rule_id": "metrics-001",
        "title": "Metrics fixture",
        "description": "Metrics fixture",
        "severity": "high",
        "observed_at": "2026-11-13T08:00:00Z",
        "entities": [{"type": "host", "value": "metrics-host", "role": "victim"}],
        "raw_ref": "test://metrics",
        "dedup_key": f"metrics:{uuid.uuid4()}",
        "labels": {},
        "taint": "untrusted",
    }


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI/httpx are not installed")
class MetricsApiTest(unittest.TestCase):
    def setUp(self) -> None:
        from fastapi.testclient import TestClient

        from app_w6.config import load_settings
        from app_w6.main import create_app

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        settings = replace(
            load_settings(),
            db_url="",
            db_path=str(Path(self.tmp.name) / "metrics.db"),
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
        self.headers = {"Authorization": "Bearer bare-analyst-alpha7"}

    def test_metrics_scrape_and_identity(self) -> None:
        self.client.get("/healthz")
        response = self.client.get("/metrics", headers=self.headers)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("soc_http_requests_total", response.text)
        self.assertIn('path="/healthz"', response.text)
        self.assertIn("soc_agent_runs_total", response.text)
        self.assertIn("soc_tool_calls_total", response.text)

        me = self.client.get("/v1/me", headers=self.headers)
        self.assertEqual(me.status_code, 200, me.text)
        self.assertEqual(me.json()["role"], "analyst")
        self.assertIn("metrics:read", me.json()["permissions"])

    def test_metrics_requires_authentication(self) -> None:
        response = self.client.get("/metrics")
        self.assertEqual(response.status_code, 401, response.text)

    @unittest.skipUnless(
        LANGGRAPH_AVAILABLE and FakeLlm is not None,
        "langgraph/FakeLlm are not installed",
    )
    def test_agent_run_metrics_are_recorded(self) -> None:
        assert FakeLlm is not None
        self.client.app.state.llm = FakeLlm()
        created = self.client.post(
            "/v1/alerts", json=_alert_payload(), headers=self.headers
        )
        self.assertEqual(created.status_code, 202, created.text)
        case_id = created.json()["case_id"]
        triage = self.client.post(
            f"/v1/cases/{case_id}/agent/triage", headers=self.headers
        )
        self.assertEqual(triage.status_code, 202, triage.text)

        metrics = self.client.get("/metrics", headers=self.headers)
        self.assertEqual(metrics.status_code, 200, metrics.text)
        self.assertIn(
            'soc_agent_runs_total{node="triage",status="completed"}',
            metrics.text,
        )


class MetricsRenderTest(unittest.TestCase):
    def test_labels_are_escaped(self) -> None:
        from app_w6.metrics import Metrics

        metrics = Metrics()
        metrics.observe_request("GET", '/x"y', 200, 0.25)
        metrics.observe_agent("planner", "completed")
        metrics.observe_tool("list_claims", "ok")
        text = metrics.render()
        self.assertIn('path="/x\\"y"', text)
        self.assertIn(
            'soc_agent_runs_total{node="planner",status="completed"} 1', text
        )
        self.assertIn(
            'soc_tool_calls_total{tool="list_claims",status="ok"} 1', text
        )
        self.assertIn("soc_http_request_duration_seconds_count", text)


if __name__ == "__main__":
    unittest.main()
