"""OIDC bearer-token and role-mapping tests (HS256 lab mode)."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt

FASTAPI_AVAILABLE = (
    importlib.util.find_spec("fastapi") is not None
    and importlib.util.find_spec("httpx") is not None
)


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI/httpx are not installed")
class OidcAuthTest(unittest.TestCase):
    secret = "oidc-lab-secret-at-least-32-bytes-long"
    issuer = "https://idp.lab.test"
    audience = "soc-agent"

    def setUp(self) -> None:
        from fastapi.testclient import TestClient

        from app_w6.config import load_settings
        from app_w6.main import create_app

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        settings = replace(
            load_settings(),
            db_url="",
            db_path=str(Path(self.tmp.name) / "oidc.db"),
            auth_mode="oidc",
            oidc_issuer=self.issuer,
            oidc_audience=self.audience,
            oidc_client_id="soc-agent-ui",
            oidc_role_claim="groups",
            oidc_role_map='{"soc-analysts": "analyst"}',
            oidc_algorithm="HS256",
            oidc_hs256_secret=self.secret,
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

    def _token(self, **overrides) -> str:
        claims = {
            "sub": "alice",
            "iss": self.issuer,
            "aud": self.audience,
            "groups": ["soc-analysts"],
            "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        claims.update(overrides)
        return jwt.encode(claims, self.secret, algorithm="HS256")

    def _headers(self, token: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {token}"}

    def test_oidc_role_mapping_and_permissions(self) -> None:
        response = self.client.get("/v1/me", headers=self._headers(self._token()))
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["role"], "analyst")
        self.assertEqual(body["source"], "oidc")
        self.assertEqual(body["actor_id"], "user:alice")
        self.assertIn("case:assign", body["permissions"])

    def test_static_token_is_rejected_in_oidc_mode(self) -> None:
        response = self.client.get(
            "/v1/me",
            headers={"Authorization": "Bearer bare-analyst-alpha7"},
        )
        self.assertEqual(response.status_code, 401, response.text)

    def test_wrong_issuer_is_rejected(self) -> None:
        token = self._token(iss="https://evil.test")
        response = self.client.get("/v1/me", headers=self._headers(token))
        self.assertEqual(response.status_code, 401, response.text)

    def test_unknown_group_is_rejected(self) -> None:
        token = self._token(groups=["unknown-group"])
        response = self.client.get("/v1/me", headers=self._headers(token))
        self.assertEqual(response.status_code, 401, response.text)

    def test_auth_config_exposes_no_secret(self) -> None:
        response = self.client.get("/v1/auth/config")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "oidc")
        self.assertEqual(body["oidc"]["issuer"], self.issuer)
        self.assertEqual(body["oidc"]["client_id"], "soc-agent-ui")
        self.assertNotIn("secret", str(body).lower())


if __name__ == "__main__":
    unittest.main()
