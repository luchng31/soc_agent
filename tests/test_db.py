"""Focused tests for the optional SQLite/PostgreSQL facade."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock

from app_bare import case_ops
from app_bare import db
from app_bare import server as core


class TranslationTest(unittest.TestCase):
    def test_placeholders_ignore_quoted_question_marks(self) -> None:
        sql, params = db.translate_sql(
            "SELECT '?' AS q, value FROM t WHERE id = ?", ("x",)
        )
        self.assertEqual(sql, "SELECT '?' AS q, value FROM t WHERE id = %s")
        self.assertEqual(params, ("x",))

    def test_insert_or_ignore_becomes_on_conflict(self) -> None:
        sql, _ = db.translate_sql(
            "INSERT OR IGNORE INTO entities (entity_key) VALUES (?)", ("k",)
        )
        self.assertEqual(
            sql,
            "INSERT INTO entities (entity_key) VALUES (%s) ON CONFLICT DO NOTHING",
        )

    def test_normal_insert_is_not_silently_ignored(self) -> None:
        sql, _ = db.translate_sql(
            "INSERT INTO audit_events (event_id) VALUES (?)", ("e",)
        )
        self.assertEqual(sql, "INSERT INTO audit_events (event_id) VALUES (%s)")

    def test_pragma_table_info_uses_information_schema(self) -> None:
        sql, params = db.translate_sql("PRAGMA table_info(actions)", ())
        self.assertIn("information_schema.columns", sql)
        self.assertIn("table_name = 'actions'", sql)
        self.assertEqual(params, ())

    def test_pragma_noop_is_safe(self) -> None:
        self.assertEqual(db.translate_sql("PRAGMA foreign_keys = ON", ()), ("SELECT 1", ()))

    def test_sqlite_master_is_rewritten(self) -> None:
        sql, _ = db.translate_sql(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            ("cases",),
        )
        self.assertIn("information_schema.tables", sql)
        self.assertIn("table_type = 'BASE TABLE'", sql)
        self.assertIn("table_schema = current_schema()", sql)
        self.assertIn("table_name = %s", sql)

    def test_begin_immediate_is_plain_begin(self) -> None:
        self.assertEqual(db.translate_sql("BEGIN IMMEDIATE", ()), ("BEGIN", ()))

    def test_split_sql_preserves_dollar_quoted_body(self) -> None:
        script = """
        CREATE TABLE t (id int);
        CREATE OR REPLACE FUNCTION f() RETURNS trigger AS $$
        BEGIN
          RAISE EXCEPTION 'no';
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
        DROP TRIGGER IF EXISTS x ON t;
        """
        statements = [item.strip() for item in db.split_sql(script) if item.strip()]
        self.assertEqual(len(statements), 3)
        self.assertIn("RAISE EXCEPTION", statements[1])
        self.assertTrue(statements[1].rstrip().endswith("$$ LANGUAGE plpgsql"))


class CaseOpsMigrationTest(unittest.TestCase):
    def test_legacy_sqlite_gets_case_ops_columns_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy.db"
            conn = core.connect(path)
            try:
                conn.executescript(core.SCHEMA_PATH.read_text(encoding="utf-8"))
                case_id = str(uuid.uuid4())
                timestamp = core.now_iso()
                conn.execute(
                    "INSERT INTO cases "
                    "(id, title, status, severity, created_at, updated_at) "
                    "VALUES (?, ?, 'new', 'low', ?, ?)",
                    (case_id, "legacy case", timestamp, timestamp),
                )
            finally:
                conn.close()

            core.init_full_db(path)
            conn = core.connect(path)
            try:
                columns = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(cases)")
                }
                self.assertTrue(
                    {"assignee", "sla_due_at", "tags"}.issubset(columns)
                )
                self.assertIsNotNone(
                    conn.execute(
                        "SELECT 1 FROM sqlite_master "
                        "WHERE type = 'table' AND name = 'case_comments'"
                    ).fetchone()
                )

                updated = case_ops.update_case(
                    conn,
                    case_id,
                    actor="test:migration",
                    trace_id="test:migration",
                    assignee="user:analyst",
                    tags=["p1"],
                )
                self.assertEqual(updated["assignee"], "user:analyst")
                self.assertEqual(updated["tags"], ["p1"])

                comment = case_ops.add_comment(
                    conn,
                    case_id,
                    author="test:migration",
                    body="migration works",
                    trace_id="test:migration",
                )
                self.assertEqual(comment["body"], "migration works")
                self.assertEqual(len(case_ops.list_comments(conn, case_id)), 1)
            finally:
                conn.close()


class RowNormalizationTest(unittest.TestCase):
    def test_row_supports_mapping_and_integer_indexing(self) -> None:
        row = db.Row({"a": 1, "b": 2})
        self.assertEqual(row["a"], 1)
        self.assertEqual(row[1], 2)
        self.assertEqual(dict(row), {"a": 1, "b": 2})
        self.assertEqual(set(row.keys()), {"a", "b"})

    def test_postgres_values_are_normalized(self) -> None:
        raw = {
            "id": uuid.UUID("00000000-0000-0000-0000-000000000001"),
            "created_at": datetime(2026, 1, 2, 3, 4, 5, 678000, tzinfo=timezone.utc),
            "payload": {"b": 2, "a": 1},
            "confidence": Decimal("0.50"),
        }

        class FakeCursor:
            def fetchone(self) -> dict:
                return raw

        row = db.Cursor(FakeCursor(), postgres=True).fetchone()
        self.assertEqual(row["id"], "00000000-0000-0000-0000-000000000001")
        self.assertEqual(row["created_at"], "2026-01-02T03:04:05.678Z")
        self.assertEqual(row["payload"], '{"a":1,"b":2}')
        self.assertEqual(row["confidence"], 0.5)


class SqliteFacadeTest(unittest.TestCase):
    def test_round_trip_uses_sqlite_row_semantics(self) -> None:
        conn = db.connect(":memory:")
        try:
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
            conn.execute("BEGIN IMMEDIATE")
            self.assertTrue(conn.in_transaction)
            conn.execute("INSERT INTO t (name) VALUES (?)", ("a",))
            conn.execute("COMMIT")
            self.assertFalse(conn.in_transaction)
            row = conn.execute("SELECT * FROM t WHERE id = ?", (1,)).fetchone()
            self.assertEqual(row["name"], "a")
            self.assertEqual(row[1], "a")
        finally:
            conn.close()

    def test_target_detection_and_description(self) -> None:
        self.assertTrue(db.is_postgres_target("postgresql://user@host/db"))
        self.assertTrue(db.is_postgres_target("postgres://user@host/db"))
        self.assertFalse(db.is_postgres_target("/tmp/soc.db"))
        self.assertEqual(
            db.describe_target("postgresql://user@host/db"),
            "postgresql://user@host/db",
        )


class PostgresPoolTest(unittest.TestCase):
    """Pooled PostgreSQL connections return to the pool instead of closing."""

    def setUp(self) -> None:
        self.raw = MagicMock()
        self.pool = MagicMock()
        db._POOLS["postgresql://pool-test"] = self.pool
        self.pool.getconn.return_value = self.raw
        self.addCleanup(db._POOLS.clear)

    def test_close_returns_connection_to_pool(self) -> None:
        conn = db._connect_postgres("postgresql://pool-test")
        conn.execute("SELECT 1")
        conn.close()
        self.pool.putconn.assert_called_once_with(self.raw)
        self.raw.close.assert_not_called()

    def test_close_rolls_back_open_transaction_before_return(self) -> None:
        conn = db._connect_postgres("postgresql://pool-test")
        conn.execute("BEGIN")
        self.assertTrue(conn.in_transaction)
        conn.close()
        self.pool.putconn.assert_called_once_with(self.raw)
        rollback_sql = self.raw.execute.call_args_list[-1][0][0]
        self.assertEqual(rollback_sql, "ROLLBACK")

    def test_same_url_reuses_one_pool(self) -> None:
        db._get_pool("postgresql://pool-test")
        db._get_pool("postgresql://pool-test")
        self.pool.getconn.call_count = 0
        first = db._connect_postgres("postgresql://pool-test")
        second = db._connect_postgres("postgresql://pool-test")
        self.assertEqual(self.pool.getconn.call_count, 2)
        first.close()
        second.close()


PG_URL = (os.environ.get("SOC_DB_URL") or "").strip()


@unittest.skipUnless(PG_URL, "SOC_DB_URL is not set")
class PostgresIntegrationTest(unittest.TestCase):
    """Opt-in real-PostgreSQL check; skipped on the SQLite-only dev machine."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.original_db = core.DB_PATH
        core.DB_PATH = PG_URL
        core.init_full_db()

    @classmethod
    def tearDownClass(cls) -> None:
        core.DB_PATH = cls.original_db

    def test_case_round_trip_and_audit_append_only(self) -> None:
        conn = core.connect()
        case_id = str(uuid.uuid4())
        timestamp = core.now_iso()
        try:
            conn.execute("BEGIN")
            conn.execute(
                "INSERT INTO cases "
                "(id, title, status, severity, created_at, updated_at) "
                "VALUES (?, ?, 'new', 'low', ?, ?)",
                (case_id, "postgres facade test", timestamp, timestamp),
            )
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            self.assertEqual(row["id"], case_id)
            self.assertEqual(row["created_at"], timestamp)
            core.append_audit(
                conn,
                case_id,
                "test:postgres",
                "test",
                "case.created",
                {"source": "test"},
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM audit_events WHERE case_id = ?", (case_id,))
            conn.execute("ROLLBACK")
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
