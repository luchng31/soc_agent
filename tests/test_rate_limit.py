"""Rate-limiter unit and login middleware tests."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from app_w6.ratelimit import RateLimiter

FASTAPI_AVAILABLE = (
    importlib.util.find_spec("fastapi") is not None
    and importlib.util.find_spec("httpx") is not None
)


class RateLimiterTest(unittest.TestCase):
    def test_fixed_window_and_retry_after(self) -> None:
        limiter = RateLimiter(2, window_seconds=10)
        self.assertTrue(limiter.allow("a", now=100.0)[0])
        self.assertTrue(limiter.allow("a", now=101.0)[0])
        allowed, retry_after = limiter.allow("a", now=102.0)
        self.assertFalse(allowed)
        self.assertEqual(retry_after, 8)
        self.assertTrue(limiter.allow("a", now=111.0)[0])

    def test_keys_are_independent(self) -> None:
        limiter = RateLimiter(1)
        self.assertTrue(limiter.allow("a", now=100.0)[0])
        self.assertFalse(limiter.allow("a", now=100.1)[0])
        self.assertTrue(limiter.allow("b", now=100.1)[0])


@unittest.skipUnless(FASTAPI_AVAILABLE, "FastAPI/httpx are not installed")
class LoginRateLimitTest(unittest.TestCase):
    def setUp(self) -> None:
        from fastapi.testclient import TestClient

        from app_w6.config import load_settings
        from app_w6.main import create_app

        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        settings = replace(
            load_settings(),
            db_url="",
            db_path=str(Path(self.tmp.name) / "rate.db"),
            auth_mode="static",
            session_secret="rate-limit-test-secret",
            rate_limit_per_minute=2,
            rate_limit_login_per_minute=2,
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

    def test_login_budget_returns_429(self) -> None:
        for _ in range(2):
            response = self.client.post(
                "/v1/auth/session", json={"token": "bad-token"}
            )
            self.assertEqual(response.status_code, 401, response.text)
        response = self.client.post(
            "/v1/auth/session", json={"token": "bad-token"}
        )
        self.assertEqual(response.status_code, 429, response.text)
        self.assertGreaterEqual(int(response.headers["Retry-After"]), 1)
        self.assertEqual(response.json()["error"]["code"], "RATE_LIMITED")


if __name__ == "__main__":
    unittest.main()
