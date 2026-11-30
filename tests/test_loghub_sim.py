"""Reference log platform simulator tests (boots the REAL server in-process)."""
from __future__ import annotations

import json
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from tools.loghub_sim import DEFAULT_TOKEN, load_registry, make_test_server

BASE_DIR = Path(__file__).resolve().parents[1]
FIXTURES = BASE_DIR / "tools" / "fixtures" / "loghub"

VALID_BODY = {
    "source_type": "edr",
    "window": {"from": "2026-11-05T00:00:00Z", "to": "2026-11-05T02:00:00Z"},
    "entities": [],
    "limit": 5,
}


class LoghubSimContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._server = make_test_server(load_registry(FIXTURES))
        cls._base = f"http://127.0.0.1:{cls._server.server_address[1]}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls._server.shutdown()
        cls._server.server_close()

    def request(self, method, path, body=..., token=DEFAULT_TOKEN):
        data = None
        headers: dict[str, str] = {}
        if body is not ...:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            self._base + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    # -- surface ---------------------------------------------------------------

    def test_healthz_unauthenticated(self) -> None:
        status, payload = self.request("GET", "/healthz")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")

    def test_query_requires_bearer_token(self) -> None:
        status, payload = self.request("POST", "/v1/query", body=VALID_BODY, token=None)
        self.assertEqual((status, payload["error"]), (401, "unauthorized"))

    def test_unknown_source_type_returns_404(self) -> None:
        body = dict(VALID_BODY, source_type="s3_logs")
        status, payload = self.request("POST", "/v1/query", body=body)
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"], "unknown_source_type")

    # -- fixture story ------------------------------------------------------------

    def test_edr_story_matches_window_and_entities(self) -> None:
        body = {
            "source_type": "edr",
            "window": {"from": "2026-11-05T00:30:00Z", "to": "2026-11-05T01:30:00Z"},
            "entities": [
                {"type": "ip", "value": "203.0.113.9"},
                {"type": "user", "value": "alice"},
            ],
            "limit": 50,
        }
        status, payload = self.request("POST", "/v1/query", body=body)
        self.assertEqual(status, 200)
        self.assertEqual(
            [hit["raw_ref"] for hit in payload["hits"]],
            ["loghub://edr#1", "loghub://edr#2"],
        )
        for hit in payload["hits"]:
            self.assertEqual(hit["source_type"], "edr")
            self.assertIsInstance(hit["observed_at"], str)
            self.assertTrue(hit["observed_at"].endswith("Z"))
        self.assertEqual(payload["total_scanned"], 6)  # skips still counted

    def test_numeric_offset_timestamp_is_tolerated(self) -> None:
        body = {
            "source_type": "identity",
            "window": {"from": "2026-11-05T01:01:30Z", "to": "2026-11-05T01:03:30Z"},
            "entities": [{"type": "user", "value": "alice"}],
            "limit": 50,
        }
        status, payload = self.request("POST", "/v1/query", body=body)
        self.assertEqual(status, 200)
        self.assertEqual([hit["raw_ref"] for hit in payload["hits"]], ["loghub://identity#4"])
        self.assertEqual(payload["hits"][0]["observed_at"], "2026-11-05T01:02:00Z")

    def test_inclusive_window_bounds(self) -> None:
        edge = "2026-11-05T01:00:00Z"
        body = {
            "source_type": "edr",
            "window": {"from": edge, "to": edge},
            "entities": [{"type": "ip", "value": "203.0.113.9"}],
            "limit": 50,
        }
        status, payload = self.request("POST", "/v1/query", body=body)
        self.assertEqual(status, 200)
        self.assertEqual([hit["raw_ref"] for hit in payload["hits"]], ["loghub://edr#1"])

    def test_pagination_walk_is_deterministic(self) -> None:
        body = {
            "source_type": "ndr",
            "window": {"from": "2026-11-05T00:30:00Z", "to": "2026-11-05T01:30:00Z"},
            "entities": [{"type": "ip", "value": "203.0.113.9"}],
            "limit": 5,
        }
        refs: list[str] = []
        cursor: str | None = None
        scanned_seen: set[int] = set()
        for _ in range(100):  # bounded walk
            page_body = dict(body, cursor=cursor)
            status, payload = self.request("POST", "/v1/query", body=page_body)
            self.assertEqual(status, 200)
            refs.extend(hit["raw_ref"] for hit in payload["hits"])
            scanned_seen.add(payload["total_scanned"])
            cursor = payload.get("next_cursor")
            if cursor is None:
                break
        self.assertIsNone(cursor)
        self.assertEqual(len(refs), 258)  # 2 alerts + 256 identical beacons
        expected = ["loghub://ndr#1", "loghub://ndr#2"] + [f"loghub://ndr#{n}" for n in range(5, 261)]
        self.assertEqual(sorted(refs), sorted(expected))
        # deterministic ordering: observed_at ASC, then raw_ref ASC
        self.assertEqual(refs[:2], ["loghub://ndr#1", "loghub://ndr#2"])
        self.assertEqual(refs[2:], sorted(refs[2:]))
        self.assertEqual(scanned_seen, {260})  # constant across pages

    def test_first_page_opens_with_next_cursor(self) -> None:
        body = dict(
            VALID_BODY,
            source_type="ndr",
            limit=3,
            entities=[{"type": "ip", "value": "203.0.113.9"}],
        )
        status, payload = self.request("POST", "/v1/query", body=body)
        self.assertEqual(status, 200)
        self.assertEqual(len(payload["hits"]), 3)
        self.assertIn("next_cursor", payload)

    # -- validation -------------------------------------------------------------

    def test_limit_bounds_rejected(self) -> None:
        body = dict(VALID_BODY, limit=0)
        status, payload = self.request("POST", "/v1/query", body=body)
        self.assertEqual((status, payload["error"]), (400, "bad_request"))
        body = dict(VALID_BODY, limit=201)
        status, payload = self.request("POST", "/v1/query", body=body)
        self.assertEqual((status, payload["error"]), (400, "bad_request"))

    def test_window_and_entities_and_cursor_rejected(self) -> None:
        cases = [
            dict(VALID_BODY, window={"from": "not-a-time", "to": "2026-11-05T01:00:00Z"}),
            dict(VALID_BODY, entities=[{"type": "ip"}]),  # value missing
            dict(VALID_BODY, cursor="!!!"),
        ]
        for body in cases:
            status, payload = self.request("POST", "/v1/query", body=body)
            self.assertEqual((status, payload["error"]), (400, "bad_request"), body)

    def test_unknown_get_path_returns_404(self) -> None:
        status, payload = self.request("GET", "/nope")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
