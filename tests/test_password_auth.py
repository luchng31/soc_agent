"""Password-login and service-token authentication tests for the target stack."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

FASTAPI_AVAILABLE = (
    importlib.util.find_spec("fastapi") is not None
    and importlib.util.find_spec("httpx") is not None
)
USERNAME = "analyst"
PASSWORD = "review-password-42"
SALT = b"fixed-salt-for-test"
PASSWORD_HASH = hashlib.pbkdf2_hmac(
    "sha256", PASSWORD.encode("utf-8"), SALT, 200_000
)


class PasswordHashTest(unittest.TestCase):
    def test_from_env_hashes_credentials_and_verifies(self) -> None:
        from app_w6.config import Settings

        env = {"SOC_HUMAN_USERNAME": USERNAME, "SOC_HUMAN_PASSWORD": PASSWORD}
        with patch.dict(os.environ, env, clear=True):
            settings = Settings.from_env()
        self.assertEqual(settings.auth_mode, "password")
        self.assertTrue(settings.verify_human_password(f" {USERNAME} ", PASSWORD))
        self.assertFalse(settings.verify_human_password(USERNAME, "wrong"))
        self.assertFalse(settings.verify_human_password("other", PASSWORD))
        self.assertNotIn(PASSWORD, repr(settings))

    def test_without_credentials_no_human_login(self) -> None:
        from app_w6.config import Settings

        with patch.dict(os.environ, {}, clear=True):
            settings = Settings.from_env()
        self.assertFalse(settings.verify_human_password(USERNAME, PASSWORD))


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI/httpx are not installed")
class PasswordAuthTest(unittest.TestCase):
    def _client(self, **overrides):
        from fastapi.testclient import TestClient

        from app_w6.config import load_settings
        from app_w6.main import create_app

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = {
            "db_url": "",
            "db_path": str(Path(self.tmp.name) / "password-auth.db"),
            "auth_mode": "password",
            "human_username": USERNAME,
            "human_password_salt": SALT,
            "human_password_hash": PASSWORD_HASH,
            "session_secret": "password-auth-test-secret-at-least-32",
            "neo4j_enabled": False,
            "redis_enabled": False,
            "minio_enabled": False,
            "opa_enabled": False,
            "auto_investigation": False,
            "seed_demo": False,
            "cors_origins": (),
            "llm_api_key": "test-key",
            "llm_model": "fake-model",
        }
        base.update(overrides)
        settings = replace(load_settings(), **base)
        client = TestClient(create_app(settings))
        client.__enter__()
        self.addCleanup(client.__exit__, None, None, None)
        return client

    def test_password_login_sets_session_and_me_uses_it(self) -> None:
        client = self._client()
        response = client.post(
            "/v1/auth/session", json={"username": USERNAME, "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("HttpOnly", response.headers.get("set-cookie", ""))
        self.assertEqual(response.json()["role"], "admin")
        self.assertEqual(response.json()["source"], "password")

        me = client.get("/v1/me")
        self.assertEqual(me.status_code, 200, me.text)
        self.assertEqual(me.json()["actor_id"], "user:analyst")
        self.assertEqual(me.json()["source"], "session")
        self.assertIn("action:approve", me.json()["permissions"])

    def test_wrong_password_is_rejected(self) -> None:
        client = self._client()
        response = client.post(
            "/v1/auth/session", json={"username": USERNAME, "password": "wrong"}
        )
        self.assertEqual(response.status_code, 401, response.text)
        self.assertEqual(response.json()["error"]["code"], "UNAUTHORIZED")

    def test_static_human_token_is_rejected(self) -> None:
        client = self._client()
        response = client.post(
            "/v1/auth/session", json={"token": "bare-analyst-alpha7"}
        )
        self.assertEqual(response.status_code, 401, response.text)

    def test_service_token_still_authenticates_operations(self) -> None:
        client = self._client()
        response = client.get(
            "/v1/me", headers={"Authorization": "Bearer bare-service-delta4"}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["role"], "service")
        self.assertIn("agent:run", response.json()["permissions"])

    def test_login_requires_configured_account(self) -> None:
        client = self._client(human_username="", human_password_hash=b"")
        response = client.post(
            "/v1/auth/session", json={"username": USERNAME, "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["error"]["code"], "LOGIN_NOT_CONFIGURED")

    def test_login_requires_session_secret(self) -> None:
        client = self._client(session_secret="")
        response = client.post(
            "/v1/auth/session", json={"username": USERNAME, "password": PASSWORD}
        )
        self.assertEqual(response.status_code, 503, response.text)
        self.assertEqual(response.json()["error"]["code"], "SESSION_NOT_CONFIGURED")

    def test_auth_config_reports_password_login(self) -> None:
        client = self._client()
        response = client.get("/v1/auth/config")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["mode"], "password")
        self.assertTrue(response.json()["password_login"])


if __name__ == "__main__":
    unittest.main()
