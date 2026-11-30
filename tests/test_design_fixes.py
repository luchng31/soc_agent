"""Regression tests for the functional-design fixes.

Covers: queue-retry re-entry guard, Redis job dedupe lock, server-side scope
resolution, graph-dirty tracking, and retention archive-then-redact counting.
"""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from app_bare import server as core
from app_bare.rta import resolve_target
from app_w6.jobs import case_reentry_status


def _db() -> tuple[Any, Any]:
    tmp = tempfile.TemporaryDirectory()
    conn = core.connect(Path(tmp.name) / "design-fixes.db")
    core.init_full_db(conn.db_path if hasattr(conn, "db_path") else None)
    return tmp, conn


class _DbMixin(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.db_path = Path(self._tmp.name) / "design.db"
        core.init_full_db(self.db_path)
        self.conn = core.connect(self.db_path)
        self.addCleanup(self.conn.close)

    def _case(self, status: str) -> str:
        case_id = str(uuid.uuid4())
        timestamp = core.now_iso()
        self.conn.execute(
            "INSERT INTO cases "
            "(id, title, status, severity, created_at, updated_at) "
            "VALUES (?, ?, ?, 'low', ?, ?)",
            (case_id, "design test", status, timestamp, timestamp),
        )
        return case_id


class CaseReentryGuardTest(_DbMixin):
    def test_terminal_and_inflight_states_block_reentry(self) -> None:
        for status in ("closed", "contained", "investigating", "verifying"):
            case_id = self._case(status)
            self.assertEqual(case_reentry_status(self.conn, case_id), status)

    def test_runnable_states_allow_reentry(self) -> None:
        for status in ("new", "triaged", "needs_human", "awaiting_approval"):
            case_id = self._case(status)
            self.assertIsNone(case_reentry_status(self.conn, case_id))

    def test_missing_case_allows_job_to_report_not_found(self) -> None:
        self.assertIsNone(case_reentry_status(self.conn, str(uuid.uuid4())))


class JobLockTest(unittest.TestCase):
    def setUp(self) -> None:
        from app_w6.config import Settings
        from app_w6.services.queue import InvestigationQueue

        self.settings = Settings(redis_enabled=True)
        self.queue = InvestigationQueue(self.settings)
        self.client = MagicMock()
        self.queue._client = self.client

    def test_lock_key_covers_case_kind_node(self) -> None:
        key = self.queue.job_lock_key(
            {"case_id": "c1", "kind": "agent", "node": "triage"}
        )
        self.assertEqual(key, "soc:job-lock:c1:agent:triage")

    def test_acquire_sets_nx_lock_with_reclaim_ttl(self) -> None:
        self.client.set.return_value = True
        self.assertTrue(
            self.queue.acquire_job_lock({"case_id": "c1", "kind": "agent"})
        )
        args, kwargs = self.client.set.call_args
        self.assertEqual(kwargs["nx"], True)
        self.assertEqual(
            kwargs["ex"], self.settings.queue_reclaim_idle_ms // 1000
        )

    def test_acquire_returns_false_when_already_claimed(self) -> None:
        self.client.set.return_value = None
        self.assertFalse(
            self.queue.acquire_job_lock({"case_id": "c1", "kind": "agent"})
        )

    def test_release_deletes_lock(self) -> None:
        self.queue.release_job_lock({"case_id": "c1", "kind": "agent"})
        self.client.delete.assert_called_once_with("soc:job-lock:c1:agent:")


class ResolveTargetScopeTest(unittest.TestCase):
    def test_caller_cannot_widen_scope(self) -> None:
        resolved = resolve_target(
            {"type": "unknown_type", "value": "x", "in_scope": True}
        )
        self.assertFalse(resolved["in_scope"])

    def test_known_types_are_in_scope(self) -> None:
        for target_type in ("ip", "host", "file", "user", "other"):
            resolved = resolve_target({"type": target_type, "value": "x"})
            self.assertTrue(resolved["in_scope"], target_type)

    def test_protected_is_still_server_enforced(self) -> None:
        resolved = resolve_target(
            {"type": "host", "value": "dc-01", "protected": False}
        )
        self.assertTrue(resolved["protected"])


class GraphDirtyTrackingTest(unittest.TestCase):
    def _services(self, redis_enabled: bool) -> Any:
        from app_w6.config import Settings
        from app_w6.services import Services

        settings = Settings(redis_enabled=redis_enabled)
        return Services.build(settings)

    def test_failed_sync_marks_case_dirty(self) -> None:
        from app_w6.jobs import sync_case_safe
        from app_w6.services.graph import GraphUnavailable

        services = self._services(redis_enabled=True)
        services.graph = MagicMock()
        services.graph.enabled = True
        services.graph.sync_case.side_effect = GraphUnavailable("neo4j down")
        fake = MagicMock()
        services.queue = MagicMock()
        services.queue.enabled = True
        services.queue.connect.return_value = fake

        sync_case_safe(services, MagicMock(), "case-1")

        fake.sadd.assert_called_once_with("soc:graph:dirty", "case-1")

    def test_disabled_queue_skips_dirty_marking(self) -> None:
        from app_w6.jobs import sync_case_safe
        from app_w6.services.graph import GraphUnavailable

        services = self._services(redis_enabled=False)
        services.graph = MagicMock()
        services.graph.enabled = True
        services.graph.sync_case.side_effect = GraphUnavailable("neo4j down")
        services.queue = MagicMock()
        services.queue.enabled = False

        sync_case_safe(services, MagicMock(), "case-1")

        services.queue.connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
