"""HTTP contract tests for the v1 on-demand investigator.

The tests drive the real local HTTP handler against a throw-away SQLite
database and an in-process fake log platform that implements the frozen
``POST /v1/query`` contract.  No external network or process is involved.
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from app_bare import server as core
from app_bare.app import LocalHandler
from app_bare.auth import ANALYST_TOKEN, APPROVER_TOKEN
from app_bare.scenario_runner import run_scenario

BASE_DIR = Path(__file__).resolve().parents[1]
W4_SCENARIO = BASE_DIR / "scenarios" / "w4_excytin_38" / "scenario.json"

ENV_KEYS = (
    "SOC_LOGHUB_URL",
    "SOC_LOGHUB_TOKEN",
    "SOC_INVESTIGATION_SOURCES",
    "SOC_INVESTIGATION_WINDOW_MINUTES",
    "SOC_INVESTIGATION_MAX_PER_SOURCE",
    "SOC_INVESTIGATION_AUTO",
)


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(
        timezone.utc
    )


def _format_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _leaves(node: object) -> list[str]:
    values: list[str] = []

    def walk(value: object) -> None:
        if isinstance(value, dict):
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
        elif isinstance(value, str):
            values.append(value)

    walk(node)
    return values


def _matches(event: object, entities: list[dict[str, str]]) -> bool:
    leaves = _leaves(event)
    for entity in entities:
        value = entity["value"]
        for leaf in leaves:
            if leaf == value or value in leaf:
                return True
    return False


class _FakeLoghubServer(ThreadingHTTPServer):
    daemon_threads = True


class _FakeLoghubHandler(BaseHTTPRequestHandler):
    server: _FakeLoghubServer

    def log_message(self, fmt: str, *args) -> None:  # noqa: A003 - stdlib API
        return

    def _send(self, status: int, payload: object) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - stdlib API
        server = self.server
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except ValueError:
            self._send(400, {"error": "bad_request"})
            return
        server.requests.append(
            {
                "path": self.path,
                "body": body,
                "authorization": self.headers.get("Authorization", ""),
                "content_type": self.headers.get("Content-Type", ""),
            }
        )
        if self.path != "/v1/query":
            self._send(404, {"error": "unknown_source_type"})
            return
        if server.fail_status is not None:
            self._send(server.fail_status, {"error": "unavailable"})
            return
        if self.headers.get("Authorization", "") != f"Bearer {server.token}":
            self._send(401, {"error": "unauthorized"})
            return
        if not isinstance(body, dict):
            self._send(400, {"error": "bad_request"})
            return
        fail_source = getattr(server, "fail_source", None)
        if fail_source and body.get("source_type") in fail_source:
            self._send(fail_source[body.get("source_type")], {"error": "unavailable"})
            return
        source_type = body.get("source_type")
        window = body.get("window") or {}
        entities = body.get("entities") or []
        try:
            not_before = _parse_ts(window["from"])
            not_after = _parse_ts(window["to"])
        except (KeyError, TypeError, ValueError):
            self._send(400, {"error": "bad_request"})
            return
        matching = []
        for hit in server.dataset:
            if hit["source_type"] != source_type:
                continue
            observed = _parse_ts(hit["observed_at"])
            if observed < not_before or observed > not_after:
                continue
            if not _matches(hit["event"], entities):
                continue
            matching.append(hit)
        matching.sort(key=lambda hit: (hit["observed_at"], hit["raw_ref"]))

        try:
            limit = int(body.get("limit", 200))
        except (TypeError, ValueError):
            self._send(400, {"error": "bad_request"})
            return
        if server.page_size is not None:
            limit = min(limit, server.page_size)
        offset = 0
        if body.get("cursor"):
            try:
                offset = int(body["cursor"])
            except (TypeError, ValueError):
                self._send(400, {"error": "bad_request"})
                return
        page = matching[offset : offset + limit]
        next_offset = offset + len(page)
        next_cursor = str(next_offset) if next_offset < len(matching) else None
        self._send(
            200,
            {
                "hits": page,
                "next_cursor": next_cursor,
                "total_scanned": len(matching),
            },
        )


class FakeLoghub:
    """Threaded in-process fake of the frozen log-platform contract."""

    def __init__(self, token: str = "loghub-sim-alpha1") -> None:
        self.server = _FakeLoghubServer(("127.0.0.1", 0), _FakeLoghubHandler)
        self.server.token = token
        self.server.dataset = []
        self.server.page_size = None
        self.server.fail_status = None
        self.server.fail_source = None
        self.server.requests = []
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    @property
    def dataset(self) -> list[dict]:
        return self.server.dataset

    @dataset.setter
    def dataset(self, value: list[dict]) -> None:
        self.server.dataset = value

    @property
    def requests(self) -> list[dict]:
        return self.server.requests

    @property
    def page_size(self) -> int | None:
        return self.server.page_size

    @page_size.setter
    def page_size(self, value: int | None) -> None:
        self.server.page_size = value

    @property
    def fail_status(self) -> int | None:
        return self.server.fail_status

    @fail_status.setter
    def fail_status(self, value: int | None) -> None:
        self.server.fail_status = value

    @property
    def fail_source(self) -> dict[str, int] | None:
        return self.server.fail_source

    @fail_source.setter
    def fail_source(self, value: dict[str, int] | None) -> None:
        self.server.fail_source = value

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    @staticmethod
    def hit(
        source_type: str,
        observed_at: str,
        event: dict,
        raw_ref: str,
    ) -> dict:
        return {
            "source_type": source_type,
            "observed_at": observed_at,
            "event": event,
            "raw_ref": raw_ref,
        }


class InvestigatorApiTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "app.db"
        self.original_db = core.DB_PATH
        core.DB_PATH = self.db_path
        core.init_full_db(self.db_path)
        self.scenario = run_scenario(self.db_path, W4_SCENARIO)
        self.assertTrue(self.scenario["passed"])
        self.scenario_case_id = self.scenario["case_id"]

        self.env_backup = {key: os.environ.get(key) for key in ENV_KEYS}
        for key in ENV_KEYS:
            os.environ.pop(key, None)
        self.addCleanup(self._restore_env)

        self.fake = FakeLoghub()
        self.addCleanup(self.fake.close)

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
        token: str | None = ANALYST_TOKEN,
        actor: str | None = None,
    ) -> tuple[int, dict]:
        data = None
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if actor:
            headers["X-Actor"] = actor
        request = urllib.request.Request(
            self.base + path, data=data, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def _investigate(
        self, case_id: str, *, token: str | None = ANALYST_TOKEN
    ) -> tuple[int, dict]:
        return self._request(
            "POST", f"/v1/cases/{case_id}/investigate", token=token
        )

    def _ingest_alert(
        self,
        *,
        entities: list[dict],
        observed_at: str,
        title: str = "suspicious activity",
        source_type: str = "edr",
    ) -> dict:
        body = {
            "alert_id": str(uuid.uuid4()),
            "source": "edr-lab",
            "source_type": source_type,
            "title": title,
            "severity": "high",
            "observed_at": observed_at,
            "raw_ref": f"edr://{uuid.uuid4().hex}",
            "dedup_key": uuid.uuid4().hex,
            "entities": entities,
        }
        status, payload = self._request("POST", "/v1/alerts", body)
        self.assertEqual(status, 202, payload)
        return payload

    def _case(self, case_id: str) -> dict:
        status, payload = self._request("GET", f"/v1/cases/{case_id}")
        self.assertEqual(status, 200, payload)
        return payload

    def _audit(self, case_id: str) -> dict:
        status, payload = self._request(
            "GET", f"/v1/cases/{case_id}/audit"
        )
        self.assertEqual(status, 200, payload)
        return payload

    def _db(self):
        return core.connect()

    def _claim_row(self, case_id: str, claim_id: str):
        conn = self._db()
        try:
            return conn.execute(
                "SELECT * FROM claims WHERE case_id = ? AND claim_id = ?",
                (case_id, claim_id),
            ).fetchone()
        finally:
            conn.close()

    def _supports(self, claim_id: str) -> list[dict]:
        conn = self._db()
        try:
            rows = conn.execute(
                "SELECT evidence_id, relation FROM claim_evidence "
                "WHERE claim_id = ? ORDER BY evidence_id",
                (claim_id,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def _claim_by_type(self, summary: dict, claim_type: str) -> dict:
        for claim in summary["claims"]:
            if claim["claim_type"] == claim_type:
                return claim
        self.fail(f"claim type {claim_type!r} not found in {summary['claims']}")

    # ---------- tests ----------

    def test_unset_platform_url_returns_503(self) -> None:
        status, payload = self._investigate(self.scenario_case_id)
        self.assertEqual(status, 503, payload)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")
        self.assertEqual(payload["error"]["message"], "investigator not configured")

    def test_auth_and_role_gates(self) -> None:
        status, payload = self._investigate(self.scenario_case_id, token=None)
        self.assertEqual(status, 401, payload)
        self.assertEqual(payload["error"]["code"], "UNAUTHORIZED")

        status, payload = self._request(
            "POST",
            f"/v1/cases/{self.scenario_case_id}/investigate",
            token=ANALYST_TOKEN,
            actor="user:approver",
        )
        self.assertEqual(status, 403, payload)
        self.assertEqual(payload["error"]["code"], "FORBIDDEN")

        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        status, payload = self._investigate(
            self.scenario_case_id, token=APPROVER_TOKEN
        )
        self.assertEqual(status, 200, payload)
        self.assertEqual(payload["case_id"], self.scenario_case_id)
        self.assertEqual(payload["investigation"]["sources_queried"], ["edr", "ndr", "identity"])

    def test_unknown_case_and_case_without_alerts(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        status, payload = self._investigate(str(uuid.uuid4()))
        self.assertEqual(status, 404, payload)
        self.assertEqual(payload["error"]["code"], "NOT_FOUND")
        self.assertEqual(payload["error"]["message"], "case not found")

        empty_case = str(uuid.uuid4())
        timestamp = core.now_iso()
        conn = self._db()
        try:
            conn.execute(
                "INSERT INTO cases (id, title, status, severity, created_at, updated_at) "
                "VALUES (?, 'empty', 'new', 'low', ?, ?)",
                (empty_case, timestamp, timestamp),
            )
        finally:
            conn.close()
        status, payload = self._investigate(empty_case)
        self.assertEqual(status, 400, payload)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")
        self.assertEqual(
            payload["error"]["message"], "case has no alerts to investigate"
        )

    def test_platform_feed_auto_claims_and_second_source_group_flip(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        self.fake.dataset = [
            FakeLoghub.hit(
                "edr",
                "2026-11-05T01:00:30.000Z",
                {"src_ip": "203.0.113.9", "action": "block"},
                "loghub://edr#1",
            )
        ]
        ingested = self._ingest_alert(
            entities=[{"type": "ip", "value": "203.0.113.9", "role": "target"}],
            observed_at="2026-11-05T01:00:00.000Z",
        )
        case_id = ingested["case_id"]
        # Default auto-trigger is off: ingest must not query the platform.
        self.assertEqual(self.fake.requests, [])
        self.assertEqual(self._case(case_id)["claims"], [])

        status, payload = self._investigate(case_id)
        self.assertEqual(status, 200, payload)
        summary = payload["investigation"]
        self.assertEqual(summary["sources_queried"], ["edr", "ndr", "identity"])
        self.assertEqual(summary["evidence_added"], 1)
        self.assertEqual(summary["platform_hits_total"], 1)
        self.assertEqual(len(summary["claims"]), 2)

        observation = self._claim_by_type(summary, "observation")
        rationale = self._claim_by_type(summary, "action_rationale")
        self.assertEqual(observation["status"], "supported")
        self.assertEqual(rationale["status"], "insufficient")
        self.assertEqual(rationale["source_groups"], ["edr"])

        alert_id = ingested["alert_id"]
        expected_obs = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"soc-agent:{case_id}:claim:auto-obs:{alert_id}",
            )
        )
        self.assertEqual(observation["claim_id"], expected_obs)
        self.assertEqual(
            observation["claim_id"], self._claim_by_type(summary, "observation")["claim_id"]
        )
        self.assertGreaterEqual(len(self._supports(observation["claim_id"])), 1)

        # The platform now yields a second, independent source group with the
        # same entity.  The high-impact action_rationale must flip to supported.
        before_links = len(self._supports(rationale["claim_id"]))
        self.fake.dataset = self.fake.dataset + [
            FakeLoghub.hit(
                "identity",
                "2026-11-05T01:00:45.000Z",
                {"user": "alice", "src_ip": "203.0.113.9"},
                "loghub://identity#1",
            )
        ]
        status, payload = self._investigate(case_id)
        self.assertEqual(status, 200, payload)
        summary = payload["investigation"]
        self.assertEqual(summary["evidence_added"], 1)
        self.assertEqual(len(summary["claims"]), 2)
        rationale = self._claim_by_type(summary, "action_rationale")
        self.assertEqual(rationale["status"], "supported")
        self.assertEqual(rationale["source_groups"], ["edr", "identity"])
        self.assertEqual(
            len(self._supports(rationale["claim_id"])), before_links + 1
        )
        self.assertEqual(
            self._claim_by_type(summary, "observation")["status"], "supported"
        )

    def test_second_investigation_is_idempotent(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        self.fake.dataset = [
            FakeLoghub.hit(
                "edr",
                "2026-11-05T01:00:30.000Z",
                {"src_ip": "203.0.113.9"},
                "loghub://edr#1",
            ),
            FakeLoghub.hit(
                "identity",
                "2026-11-05T01:00:40.000Z",
                {"src_ip": "203.0.113.9", "user": "alice"},
                "loghub://identity#1",
            ),
        ]
        ingested = self._ingest_alert(
            entities=[{"type": "ip", "value": "203.0.113.9"}],
            observed_at="2026-11-05T01:00:00.000Z",
        )
        case_id = ingested["case_id"]

        status, first = self._investigate(case_id)
        self.assertEqual(status, 200, first)
        first_summary = first["investigation"]
        self.assertEqual(first_summary["evidence_added"], 2)

        status, second = self._investigate(case_id)
        self.assertEqual(status, 200, second)
        second_summary = second["investigation"]
        self.assertEqual(second_summary["evidence_added"], 0)
        self.assertEqual(second_summary["links_added"], 0)
        self.assertEqual(second_summary["platform_hits_total"], 2)
        self.assertEqual(second_summary["claims"], first_summary["claims"])

        audit = self._audit(case_id)
        self.assertTrue(audit["chain_valid"])
        finished = [
            item
            for item in audit["items"]
            if item["event_type"] == "investigate.finished"
        ]
        self.assertEqual(len(finished), 2)
        self.assertTrue(all(item["payload"]["ok"] for item in finished))

    def test_auto_trigger_runs_once_and_dedup_does_not_trigger(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        os.environ["SOC_INVESTIGATION_AUTO"] = "1"
        self.fake.dataset = [
            FakeLoghub.hit(
                "edr",
                "2026-11-05T01:00:30.000Z",
                {"src_ip": "203.0.113.9"},
                "loghub://edr#auto-1",
            )
        ]
        body = {
            "alert_id": str(uuid.uuid4()),
            "source": "edr-lab",
            "source_type": "edr",
            "title": "auto trigger",
            "severity": "high",
            "observed_at": "2026-11-05T01:00:00.000Z",
            "raw_ref": "edr://auto-trigger",
            "dedup_key": "auto-trigger-dedup",
            "entities": [{"type": "ip", "value": "203.0.113.9"}],
        }
        status, first = self._request("POST", "/v1/alerts", body)
        self.assertEqual(status, 202, first)
        self.assertFalse(first["deduplicated"])
        case_id = first["case_id"]

        # The inline auto-trigger completed before the 202 response.
        case = self._case(case_id)
        self.assertEqual(len(case["claims"]), 2)
        audit = self._audit(case_id)
        started = [
            item
            for item in audit["items"]
            if item["event_type"] == "investigate.started"
        ]
        finished = [
            item
            for item in audit["items"]
            if item["event_type"] == "investigate.finished"
        ]
        self.assertEqual(len(started), 1)
        self.assertEqual(len(finished), 1)
        self.assertTrue(finished[0]["payload"]["ok"])
        requests_after_first = len(self.fake.requests)
        self.assertGreater(requests_after_first, 0)

        status, second = self._request("POST", "/v1/alerts", body)
        self.assertEqual(status, 202, second)
        self.assertTrue(second["deduplicated"])
        self.assertEqual(len(self.fake.requests), requests_after_first)
        audit = self._audit(case_id)
        self.assertEqual(
            len(
                [
                    item
                    for item in audit["items"]
                    if item["event_type"] == "investigate.started"
                ]
            ),
            1,
        )

    def test_existing_scenario_claims_are_reverified_not_recreated(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        os.environ["SOC_INVESTIGATION_SOURCES"] = "edr,identity"
        self.fake.dataset = [
            FakeLoghub.hit(
                "edr",
                "2024-06-26T15:49:45.000Z",
                {"host": "vnevado-win11a", "process": "powershell.exe"},
                "loghub://edr#w4-1",
            ),
            FakeLoghub.hit(
                "identity",
                "2024-06-26T15:49:50.000Z",
                {"host": "vnevado-win11a", "user": "nathans@vnevado.alpineskihouse.co"},
                "loghub://identity#w4-1",
            ),
        ]
        status, payload = self._investigate(self.scenario_case_id)
        self.assertEqual(status, 200, payload)
        summary = payload["investigation"]
        self.assertEqual(len(summary["claims"]), 5)

        conn = self._db()
        try:
            self.assertEqual(
                conn.execute(
                    "SELECT COUNT(*) AS n FROM claims WHERE case_id = ?",
                    (self.scenario_case_id,),
                ).fetchone()["n"],
                5,
            )
        finally:
            conn.close()

        comparisons = {
            item["claim_key"]: item for item in self.scenario["comparisons"]
        }
        c5 = comparisons["c5_exfiltration"]
        c5_summary = next(
            item for item in summary["claims"] if item["claim_id"] == c5["claim_id"]
        )
        self.assertEqual(c5_summary["status"], "supported")
        self.assertEqual(c5_summary["source_groups"], ["edr", "identity"])

        # c4 only has host:vnevado-win10e; no new hit intersects it, so it must
        # not receive any of the new platform links.
        c4 = comparisons["c4_single_host"]
        c4_links = {link["evidence_id"] for link in self._supports(c4["claim_id"])}
        conn = self._db()
        try:
            new_ids = {
                row["evidence_id"]
                for row in conn.execute(
                    "SELECT evidence_id FROM evidence WHERE case_id = ? "
                    "AND (source = 'loghub:identity' OR source = 'loghub:edr')",
                    (self.scenario_case_id,),
                ).fetchall()
            }
        finally:
            conn.close()
        self.assertTrue(new_ids)
        self.assertEqual(c4_links.intersection(new_ids), set())

    def test_platform_request_shape_and_window(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        self.fake.dataset = []
        status, payload = self._investigate(self.scenario_case_id)
        self.assertEqual(status, 200, payload)
        self.assertEqual(len(self.fake.requests), 3)

        scenario = json.loads(W4_SCENARIO.read_text(encoding="utf-8"))
        observed = [_parse_ts(item["alert"]["observed_at"]) for item in scenario["alerts"]]
        expected_window = {
            "from": _format_ts(min(observed) - timedelta(minutes=30)),
            "to": _format_ts(max(observed) + timedelta(minutes=30)),
        }
        requested_sources = []
        for request in self.fake.requests:
            body = request["body"]
            self.assertEqual(
                set(body), {"source_type", "window", "entities", "limit", "cursor"}
            )
            self.assertEqual(body["window"], expected_window)
            self.assertEqual(body["limit"], 200)
            self.assertIsNone(body["cursor"])
            self.assertTrue(body["entities"])
            for entity in body["entities"]:
                self.assertEqual(set(entity), {"type", "value"})
            requested_sources.append(body["source_type"])
            self.assertTrue(request["authorization"].startswith("Bearer "))
            self.assertEqual(request["content_type"], "application/json")
        self.assertEqual(requested_sources, ["edr", "ndr", "identity"])

    def test_per_source_budget_stops_collection(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        os.environ["SOC_INVESTIGATION_SOURCES"] = "edr"
        os.environ["SOC_INVESTIGATION_MAX_PER_SOURCE"] = "4"
        self.fake.page_size = 2
        self.fake.dataset = [
            FakeLoghub.hit(
                "edr",
                f"2026-11-05T01:00:{10 + index:02d}.000Z",
                {"src_ip": "203.0.113.9", "seq": index},
                f"loghub://edr#budget-{index}",
            )
            for index in range(6)
        ]
        ingested = self._ingest_alert(
            entities=[{"type": "ip", "value": "203.0.113.9"}],
            observed_at="2026-11-05T01:00:00.000Z",
        )
        status, payload = self._investigate(ingested["case_id"])
        self.assertEqual(status, 200, payload)
        summary = payload["investigation"]
        self.assertEqual(summary["platform_hits_total"], 4)
        self.assertEqual(summary["evidence_added"], 4)
        self.assertEqual(len(self.fake.requests), 2)
        self.assertEqual(
            [request["body"]["limit"] for request in self.fake.requests], [4, 2]
        )

    def test_platform_failure_returns_502_and_rolls_back(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        self.fake.fail_status = 503
        ingested = self._ingest_alert(
            entities=[{"type": "ip", "value": "203.0.113.9"}],
            observed_at="2026-11-05T01:00:00.000Z",
        )
        case_id = ingested["case_id"]
        before = self._case(case_id)

        status, payload = self._investigate(case_id)
        self.assertEqual(status, 502, payload)
        self.assertEqual(payload["error"]["code"], "VALIDATION_ERROR")
        self.assertTrue(payload["error"]["message"].startswith("platform unreachable"))
        self.assertIn("503", payload["error"]["message"])

        after = self._case(case_id)
        self.assertEqual(after["evidence_count"], before["evidence_count"])
        self.assertEqual(after["alert_count"], before["alert_count"])
        self.assertEqual(after["updated_at"], before["updated_at"])
        self.assertEqual(after["claims"], [])

        audit = self._audit(case_id)
        self.assertTrue(audit["chain_valid"])
        types = [item["event_type"] for item in audit["items"]]
        self.assertIn("investigate.started", types)
        self.assertIn("investigate.finished", types)
        finished = next(
            item
            for item in audit["items"]
            if item["event_type"] == "investigate.finished"
        )
        self.assertFalse(finished["payload"]["ok"])
        self.assertIn("503", finished["payload"]["failure_reason"])

    def test_wrong_platform_token_fails_as_platform_error(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        self.fake.server.token = "different-token"
        status, payload = self._investigate(self.scenario_case_id)
        self.assertEqual(status, 502, payload)
        self.assertIn("401", payload["error"]["message"])
        audit = self._audit(self.scenario_case_id)
        finished = [
            item
            for item in audit["items"]
            if item["event_type"] == "investigate.finished"
        ]
        self.assertTrue(finished)
        self.assertFalse(finished[-1]["payload"]["ok"])

    def test_single_source_degradation_keeps_other_sources(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        os.environ["SOC_INVESTIGATION_SOURCES"] = "edr,ndr"
        self.fake.fail_source = {"ndr": 503}
        self.fake.dataset = [
            FakeLoghub.hit(
                "edr",
                "2026-11-05T01:01:00.000Z",
                {"src_ip": "203.0.113.9"},
                "loghub://edr#degrade-1",
            ),
        ]
        ingested = self._ingest_alert(
            entities=[{"type": "ip", "value": "203.0.113.9"}],
            observed_at="2026-11-05T01:00:00.000Z",
        )
        status, payload = self._investigate(ingested["case_id"])
        self.assertEqual(status, 200, payload)
        summary = payload["investigation"]
        self.assertEqual(summary["evidence_added"], 1)
        self.assertEqual(
            summary["source_status"],
            {
                "edr": {"ok": True, "hits": 1},
                "ndr": {"ok": False, "detail": "HTTP 503", "hits": 0},
            },
        )
        self.assertTrue(all(source in summary["sources_queried"] for source in ("edr", "ndr")))
        self.assertTrue(any(claim["status"] == "supported" for claim in summary["claims"]))
        outcome = self._case(ingested["case_id"])
        self.assertEqual(outcome["evidence_count"], 2)

    def test_entity_normalization_matches_case_and_hostnames(self) -> None:
        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        os.environ["SOC_INVESTIGATION_SOURCES"] = "edr"
        self.fake.dataset = [
            FakeLoghub.hit(
                "edr",
                "2026-11-05T01:01:10.000Z",
                {"user": "alice", "hostname": "ws07"},
                "loghub://edr#norm-1",
            ),
        ]
        ingested = self._ingest_alert(
            entities=[
                {"type": "user", "value": "Alice"},
                {"type": "host", "value": "WS07.corp.local"},
            ],
            observed_at="2026-11-05T01:00:00.000Z",
        )
        status, payload = self._investigate(ingested["case_id"])
        self.assertEqual(status, 200, payload)
        summary = payload["investigation"]
        edr_requests = [
            request
            for request in self.fake.requests
            if request["body"]["source_type"] == "edr"
        ]
        sent_values = [
            entity["value"] for entity in edr_requests[0]["body"]["entities"]
        ]
        self.assertIn("Alice", sent_values)
        self.assertIn("alice", sent_values)
        self.assertIn("WS07.corp.local", sent_values)
        self.assertIn("ws07", sent_values)
        self.assertEqual(summary["evidence_added"], 1)
        self.assertEqual(summary["platform_hits_total"], 1)
        outcome = self._case(ingested["case_id"])
        self.assertGreater(outcome["evidence_count"], 1)

    def test_report_section_appears_only_after_investigation(self) -> None:
        before = self._case(self.scenario_case_id)
        status, report = self._request(
            "GET", f"/v1/cases/{self.scenario_case_id}/report"
        )
        self.assertEqual(status, 200, report)
        self.assertNotIn("investigations", report)
        self.assertEqual(before["claims"], report["claims"])

        status, _, markdown = self._request_markdown(
            f"/v1/cases/{self.scenario_case_id}/report?format=markdown"
        )
        self.assertEqual(status, 200)
        self.assertNotIn("调查与取证", markdown)

        os.environ["SOC_LOGHUB_URL"] = self.fake.base_url
        self.fake.dataset = []
        status, payload = self._investigate(self.scenario_case_id)
        self.assertEqual(status, 200, payload)

        status, report = self._request(
            "GET", f"/v1/cases/{self.scenario_case_id}/report"
        )
        self.assertEqual(status, 200, report)
        self.assertIn("investigations", report)
        self.assertEqual(report["investigations"]["count"], 1)
        self.assertEqual(len(report["investigations"]["items"]), 1)
        self.assertTrue(report["investigations"]["items"][0]["ok"])
        self.assertEqual(len(report["investigations"]["claims"]), 5)
        self.assertTrue(
            all(
                {"claim_type", "text", "status", "source_groups"}
                <= set(claim)
                for claim in report["investigations"]["claims"]
            )
        )

        status, _, markdown = self._request_markdown(
            f"/v1/cases/{self.scenario_case_id}/report?format=markdown"
        )
        self.assertEqual(status, 200)
        self.assertIn("## 调查与取证", markdown)
        self.assertIn("| Claim type | Text | Status | Source groups |", markdown)

    def _request_markdown(self, path: str) -> tuple[int, str, str]:
        request = urllib.request.Request(
            self.base + path,
            headers={"Authorization": f"Bearer {ANALYST_TOKEN}"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return (
                    response.status,
                    response.headers.get("Content-Type", ""),
                    response.read().decode("utf-8"),
                )
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", ""), exc.read().decode(
                "utf-8"
            )


if __name__ == "__main__":
    unittest.main()
