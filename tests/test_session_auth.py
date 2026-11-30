"""Cookie session login/logout tests."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

FASTAPI_AVAILABLE = (
    importlib.util.find_spec("fastapi") is not None
    and importlib.util.find_spec("httpx") is not None
)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI/httpx are not installed")
class SessionAuthTest(unittest.TestCase):
    def setUp(self) -> None:
        from fastapi.testclient import TestClient

        from app_w6.config import load_settings
        from app_w6.main import create_app

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        settings = replace(
            load_settings(),
            db_url="",
            db_path=str(Path(self.tmp.name) / "session.db"),
            auth_mode="static",
            session_secret="session-test-secret-at-least-32-bytes",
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

    def test_login_sets_httponly_cookie_and_me_uses_it(self) -> None:
        response = self.client.post(
            "/v1/auth/session", json={"token": "bare-analyst-alpha7"}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("HttpOnly", response.headers.get("set-cookie", ""))
        self.assertEqual(response.json()["role"], "analyst")

        me = self.client.get("/v1/me")
        self.assertEqual(me.status_code, 200, me.text)
        self.assertEqual(me.json()["actor_id"], "user:analyst")
        self.assertEqual(me.json()["role"], "analyst")
        self.assertEqual(me.json()["source"], "session")

    def test_logout_clears_cookie(self) -> None:
        self.client.post(
            "/v1/auth/session", json={"token": "bare-analyst-alpha7"}
        )
        response = self.client.delete("/v1/auth/session")
        self.assertEqual(response.status_code, 200, response.text)
        me = self.client.get("/v1/me")
        self.assertEqual(me.status_code, 401, me.text)

    def test_invalid_token_is_rejected(self) -> None:
        response = self.client.post(
            "/v1/auth/session", json={"token": "not-a-real-token"}
        )
        self.assertEqual(response.status_code, 401, response.text)

    def test_tampered_cookie_is_rejected(self) -> None:
        self.client.post(
            "/v1/auth/session", json={"token": "bare-analyst-alpha7"}
        )
        cookie = self.client.cookies.get("soc_session")
        self.assertTrue(cookie)
        self.client.cookies.clear()
        self.client.cookies.set("soc_session", f"{cookie}x")
        me = self.client.get("/v1/me")
        self.assertEqual(me.status_code, 401, me.text)

    def test_auth_config_exposes_session_contract(self) -> None:
        response = self.client.get("/v1/auth/config")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["session_cookie"], "soc_session")
        self.assertGreater(body["session_ttl_seconds"], 0)


if __name__ == "__main__":
    unittest.main()
