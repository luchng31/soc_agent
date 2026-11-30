#!/usr/bin/env python3
"""SOC-Agent local bare-metal smoke server.

This is intentionally dependency-free: Python stdlib + SQLite only.
It proves the alert -> case -> audit vertical slice on a machine without
Docker/PostgreSQL/FastAPI. The production target remains the FastAPI +
PostgreSQL design in docs/系统设计说明书.md.

Run:
    python3 app_bare/server.py
    curl -s http://127.0.0.1:8080/healthz
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

try:  # imported as ``app_bare.server``
    from . import auth
    from . import db as db_backend
except ImportError:  # executed directly via ``python3 app_bare/server.py``
    import auth  # type: ignore[no-redef]
    import db as db_backend  # type: ignore[no-redef]

BASE_DIR = Path(__file__).resolve().parents[1]
DB_PATH: Path | str = (
    (os.environ.get("SOC_DB_URL") or "").strip()
    or Path(os.environ.get("SOC_DB_PATH", str(BASE_DIR / "var" / "soc.db")))
)
SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "001_init.sql"
EVIDENCE_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "002_evidence.sql"
ACTION_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "003_actions.sql"
FP_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "004_fp_registry.sql"
AGENT_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "005_agent.sql"
TOOL_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "006_tool_calls.sql"
CASE_OPS_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "007_case_ops.sql"
RETENTION_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "008_retention.sql"
POSTGRES_SCHEMA_PATH = BASE_DIR / "db" / "postgres" / "001_init.sql"
ZERO_HASH = "0" * 64
MAX_BODY = 2 * 1024 * 1024
VERSION = "0.2.0-bare"
UUID_PATH = r"[0-9a-fA-F-]{36}"

SEVERITIES = {"low", "medium", "high", "critical"}
SOURCE_TYPES = {
    "alert",
    "edr",
    "ndr",
    "waf",
    "identity",
    "asset",
    "threat_intel",
    "sandbox",
    "ticket",
    "knowledge",
    "other",
    "analyst_verdict",
}
TAINTS = {"trusted", "untrusted", "mixed"}
ENTITY_TYPES = {
    "host",
    "user",
    "ip",
    "domain",
    "file",
    "process",
    "cloud_resource",
    "other",
}
ENTITY_ROLES = {"source", "target", "actor", "victim", "related"}
CASE_STATUSES = {
    "new",
    "triaged",
    "investigating",
    "verifying",
    "awaiting_approval",
    "executing",
    "contained",
    "closed",
    "needs_human",
}

ALERT_FIELDS = {
    "alert_id",
    "source",
    "source_type",
    "rule_id",
    "title",
    "description",
    "severity",
    "observed_at",
    "ingested_at",
    "entities",
    "raw_ref",
    "dedup_key",
    "labels",
    "taint",
}
ENTITY_FIELDS = {"type", "value", "role"}
REQUIRED_ALERT_FIELDS = {
    "alert_id",
    "source",
    "source_type",
    "title",
    "severity",
    "observed_at",
    "entities",
    "raw_ref",
    "dedup_key",
}


class ValidationError(ValueError):
    pass


def now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def parse_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a UUID string")
    try:
        return str(uuid.UUID(value))
    except ValueError as exc:
        raise ValidationError(f"{field} must be a valid UUID") from exc


def parse_observed_at(value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError("observed_at must be an RFC3339 string")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("observed_at must be a valid RFC3339 timestamp") from exc
    if dt.tzinfo is None:
        raise ValidationError("observed_at must include a timezone")
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def require_string(data: dict, field: str, max_len: int) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    if len(value) > max_len:
        raise ValidationError(f"{field} exceeds {max_len} characters")
    return value


def validate_alert(data: object) -> dict:
    if not isinstance(data, dict):
        raise ValidationError("request body must be a JSON object")
    extra = set(data) - ALERT_FIELDS
    if extra:
        raise ValidationError(f"unknown fields: {sorted(extra)}")
    missing = REQUIRED_ALERT_FIELDS - set(data)
    if missing:
        raise ValidationError(f"missing required fields: {sorted(missing)}")

    alert_id = parse_uuid(data["alert_id"], "alert_id")
    source = require_string(data, "source", 128)
    source_type = data["source_type"]
    if not isinstance(source_type, str) or source_type not in SOURCE_TYPES:
        raise ValidationError(f"source_type must be one of {sorted(SOURCE_TYPES)}")
    title = require_string(data, "title", 512)
    severity = data["severity"]
    if not isinstance(severity, str) or severity not in SEVERITIES:
        raise ValidationError(f"severity must be one of {sorted(SEVERITIES)}")
    observed_at = parse_observed_at(data["observed_at"])
    raw_ref = require_string(data, "raw_ref", 1024)
    dedup_key = require_string(data, "dedup_key", 512)

    rule_id = data.get("rule_id")
    if rule_id is not None and (not isinstance(rule_id, str) or len(rule_id) > 256):
        raise ValidationError("rule_id must be a string <= 256 characters")

    description = data.get("description")
    if description is not None and (
        not isinstance(description, str) or len(description) > 8000
    ):
        raise ValidationError("description must be a string <= 8000 characters")

    entities = data["entities"]
    if not isinstance(entities, list) or not entities:
        raise ValidationError("entities must be a non-empty array")
    normalized_entities = []
    for index, entity in enumerate(entities):
        if not isinstance(entity, dict):
            raise ValidationError(f"entities[{index}] must be an object")
        extra_entity = set(entity) - ENTITY_FIELDS
        if extra_entity:
            raise ValidationError(
                f"entities[{index}] has unknown fields: {sorted(extra_entity)}"
            )
        entity_type = entity.get("type")
        if not isinstance(entity_type, str) or entity_type not in ENTITY_TYPES:
            raise ValidationError(f"entities[{index}].type is invalid")
        value = entity.get("value")
        if not isinstance(value, str) or not value.strip() or len(value) > 512:
            raise ValidationError(f"entities[{index}].value is invalid")
        role = entity.get("role")
        if role is not None and (not isinstance(role, str) or role not in ENTITY_ROLES):
            raise ValidationError(f"entities[{index}].role is invalid")
        normalized_entities.append(
            {"type": entity_type, "value": value, "role": role}
        )

    labels = data.get("labels", {})
    if not isinstance(labels, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in labels.items()
    ):
        raise ValidationError("labels must be an object of string values")

    taint = data.get("taint", "untrusted")
    if not isinstance(taint, str) or taint not in TAINTS:
        raise ValidationError(f"taint must be one of {sorted(TAINTS)}")

    return {
        "alert_id": alert_id,
        "source": source,
        "source_type": source_type,
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "observed_at": observed_at,
        "entities": normalized_entities,
        "raw_ref": raw_ref,
        "dedup_key": dedup_key,
        "labels": labels,
        "taint": taint,
    }


def connect(db_path: Path | str | None = None) -> Any:
    target = db_path if db_path is not None else DB_PATH
    return db_backend.connect(target)


def _init_postgres_schema(conn: Any) -> None:
    if not POSTGRES_SCHEMA_PATH.exists():
        raise RuntimeError(f"schema not found: {POSTGRES_SCHEMA_PATH}")
    conn.executescript(POSTGRES_SCHEMA_PATH.read_text(encoding="utf-8"))


def init_db(db_path: Path | str | None = None) -> None:
    if not SCHEMA_PATH.exists():
        raise RuntimeError(f"schema not found: {SCHEMA_PATH}")
    conn = connect(db_path)
    try:
        if conn.is_postgres:
            _init_postgres_schema(conn)
        else:
            conn.executescript(SCHEMA_PATH.read_text())
    finally:
        conn.close()


def init_full_db(db_path: Path | str | None = None) -> None:
    """Initialize the local bare-metal, evidence-model and risk-tiered response schemas used by the local app."""
    conn = connect(db_path)
    try:
        if conn.is_postgres:
            _init_postgres_schema(conn)
        else:
            for schema_path in (
                SCHEMA_PATH,
                EVIDENCE_SCHEMA_PATH,
                ACTION_SCHEMA_PATH,
                FP_SCHEMA_PATH,
                AGENT_SCHEMA_PATH,
                TOOL_SCHEMA_PATH,
                CASE_OPS_SCHEMA_PATH,
                RETENTION_SCHEMA_PATH,
            ):
                if not schema_path.exists():
                    raise RuntimeError(f"schema not found: {schema_path}")
                conn.executescript(schema_path.read_text(encoding="utf-8"))
        migrate_action_idempotency(conn)
        migrate_case_ops(conn)
    finally:
        conn.close()


def migrate_action_idempotency(conn: Any) -> None:
    """Add risk-tiered response idempotency-conflict columns to legacy databases (idempotent).

    ``payload_hash`` enables 409 IDEMPOTENCY_CONFLICT when a key is replayed
    with a different body; ``rollback_key`` makes rollback replays idempotent.
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(actions)")}
    if not columns:
        return
    if "payload_hash" not in columns:
        conn.execute(
            "ALTER TABLE actions ADD COLUMN payload_hash TEXT NOT NULL DEFAULT ''"
        )
    if "rollback_key" not in columns:
        conn.execute("ALTER TABLE actions ADD COLUMN rollback_key TEXT")


def migrate_case_ops(conn: Any) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(cases)")}
    if not columns:
        return
    sla_type = "TIMESTAMPTZ" if conn.is_postgres else "TEXT"
    for name, ddl in (
        ("assignee", "TEXT"),
        ("sla_due_at", sla_type),
        ("tags", "TEXT"),
    ):
        if name not in columns:
            conn.execute(f"ALTER TABLE cases ADD COLUMN {name} {ddl}")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS cases_assignee_idx "
        "ON cases (assignee, updated_at DESC)"
    )
    if not conn.is_postgres:
        conn.executescript(CASE_OPS_SCHEMA_PATH.read_text(encoding="utf-8"))


def append_audit(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str,
    actor: str,
    event_type: str,
    payload: dict,
) -> dict:
    last = conn.execute(
        "SELECT event_seq, event_hash FROM audit_events "
        "WHERE case_id = ? ORDER BY event_seq DESC LIMIT 1",
        (case_id,),
    ).fetchone()
    event_seq = 1 if last is None else int(last["event_seq"]) + 1
    prev_hash = ZERO_HASH if last is None else str(last["event_hash"])
    event = {
        "event_id": str(uuid.uuid4()),
        "trace_id": trace_id,
        "case_id": case_id,
        "event_seq": event_seq,
        "actor": actor,
        "event_type": event_type,
        "occurred_at": now_iso(),
        "payload": payload,
    }
    event_hash = hashlib.sha256(
        (prev_hash + canonical_json(event)).encode("utf-8")
    ).hexdigest()
    conn.execute(
        "INSERT INTO audit_events "
        "(event_id, trace_id, case_id, event_seq, actor, event_type, "
        " occurred_at, payload, prev_hash, event_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            event["event_id"],
            event["trace_id"],
            event["case_id"],
            event["event_seq"],
            event["actor"],
            event["event_type"],
            event["occurred_at"],
            canonical_json(event["payload"]),
            prev_hash,
            event_hash,
        ),
    )
    return {**event, "prev_hash": prev_hash, "event_hash": event_hash}


def verify_chain(rows: list[sqlite3.Row]) -> bool:
    prev = ZERO_HASH
    expected_seq = 1
    for row in rows:
        if int(row["event_seq"]) != expected_seq:
            return False
        if str(row["prev_hash"]) != prev:
            return False
        event = {
            "event_id": row["event_id"],
            "trace_id": row["trace_id"],
            "case_id": row["case_id"],
            "event_seq": int(row["event_seq"]),
            "actor": row["actor"],
            "event_type": row["event_type"],
            "occurred_at": row["occurred_at"],
            "payload": json.loads(row["payload"]),
        }
        expected_hash = hashlib.sha256(
            (prev + canonical_json(event)).encode("utf-8")
        ).hexdigest()
        if expected_hash != row["event_hash"]:
            return False
        prev = str(row["event_hash"])
        expected_seq += 1
    return True


def _first_broken_seq(rows: list[sqlite3.Row]) -> int | None:
    """Return the first expected sequence number that fails verification."""

    prev = ZERO_HASH
    expected_seq = 1
    for row in rows:
        if int(row["event_seq"]) != expected_seq:
            return expected_seq
        if str(row["prev_hash"]) != prev:
            return expected_seq
        event = {
            "event_id": row["event_id"],
            "trace_id": row["trace_id"],
            "case_id": row["case_id"],
            "event_seq": int(row["event_seq"]),
            "actor": row["actor"],
            "event_type": row["event_type"],
            "occurred_at": row["occurred_at"],
            "payload": json.loads(row["payload"]),
        }
        expected_hash = hashlib.sha256(
            (prev + canonical_json(event)).encode("utf-8")
        ).hexdigest()
        if expected_hash != row["event_hash"]:
            return expected_seq
        prev = str(row["event_hash"])
        expected_seq += 1
    return None


CURSOR_MAX_OFFSET = 100000


def encode_cursor(offset: int) -> str:
    """Encode a page offset as URL-safe base64 of ``offset:<n>``."""

    raw = f"offset:{int(offset)}".encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(value: str) -> int:
    """Decode and validate a cursor produced by :func:`encode_cursor`."""

    try:
        raw = base64.urlsafe_b64decode(value.encode("ascii")).decode("ascii")
    except (ValueError, UnicodeError) as exc:
        raise ValidationError("cursor is invalid") from exc
    prefix, sep, digits = raw.partition(":")
    if prefix != "offset" or not sep or not digits.isdigit():
        raise ValidationError("cursor is invalid")
    if len(digits) > 6 or int(digits) > CURSOR_MAX_OFFSET:
        raise ValidationError("cursor offset is out of range")
    return int(digits)



def _count_case_rows(conn: sqlite3.Connection, table: str, case_id: str) -> int:
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    if exists is None:
        return 0
    row = conn.execute(
        f"SELECT COUNT(*) AS n FROM {table} WHERE case_id = ?", (case_id,)
    ).fetchone()
    return int(row["n"])


def case_dict(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    keys = set(row.keys())
    item = {
        "case_id": row["id"],
        "title": row["title"],
        "status": row["status"],
        "severity": row["severity"],
        "state_version": int(row["state_version"]) if "state_version" in keys else 1,
        "alert_count": _count_case_rows(conn, "alerts", row["id"]),
        "evidence_count": _count_case_rows(conn, "evidence", row["id"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if row["scenario_id"] is not None:
        item["scenario_id"] = row["scenario_id"]
    if "evidence_snapshot_hash" in keys and row["evidence_snapshot_hash"]:
        item["evidence_snapshot_hash"] = row["evidence_snapshot_hash"]
    if "resolution" in keys and row["resolution"] is not None:
        item["resolution"] = row["resolution"]
    if "closed_at" in keys and row["closed_at"] is not None:
        item["closed_at"] = row["closed_at"]
    if "assignee" in keys:
        item["assignee"] = row["assignee"]
    if "sla_due_at" in keys:
        item["sla_due_at"] = row["sla_due_at"]
    if "tags" in keys:
        try:
            item["tags"] = json.loads(row["tags"]) if row["tags"] else []
        except (TypeError, ValueError):
            item["tags"] = []
    return item


class Handler(BaseHTTPRequestHandler):
    server_version = f"SOC-Agent/{VERSION}"

    def log_message(self, fmt: str, *args) -> None:
        print(f"{self.address_string()} - {fmt % args}", file=sys.stderr)

    def _trace_id(self) -> str:
        value = self.headers.get("X-Request-ID", "").strip()
        if value and len(value) <= 128:
            return value
        return str(uuid.uuid4())

    def _send(self, status: int, payload: object, trace_id: str) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Request-ID", trace_id)
        self.end_headers()
        self.wfile.write(body)

    def _error(
        self,
        status: int,
        code: str,
        message: str,
        trace_id: str,
        details: dict | None = None,
    ) -> None:
        error = {"code": code, "message": message, "trace_id": trace_id}
        if details:
            error["details"] = details
        self._send(status, {"error": error}, trace_id)

    def _bearer_token(self) -> str | None:
        value = self.headers.get("Authorization", "")
        parts = value.strip().split()
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        return parts[1].strip() or None

    def _authenticate(self, trace_id: str) -> bool:
        """Resolve the bearer token and bind the optional X-Actor header."""

        identity = getattr(self, "_identity", None)
        if identity is not None:
            return True
        token = self._bearer_token()
        identity = auth.CURRENT_IDENTITY(token)
        if identity is None:
            self._error(401, "UNAUTHORIZED", "authentication required", trace_id)
            return False
        actor_header = self.headers.get("X-Actor")
        if actor_header is not None:
            actor = actor_header.strip()
            if actor:
                if len(actor) > 128:
                    self._error(
                        400,
                        "VALIDATION_ERROR",
                        "X-Actor must be 1..128 characters",
                        trace_id,
                    )
                    return False
                if actor != identity.actor_id:
                    self._error(
                        403,
                        "FORBIDDEN",
                        "actor header does not match token identity",
                        trace_id,
                    )
                    return False
        self._identity = identity
        return True

    def _required_role(self, method: str, path: str) -> tuple[str, str]:
        """Return ``(role, verb)`` for a route; role ``any`` means read-only."""

        if method != "POST":
            return "any", "read"
        if re.fullmatch(rf"/v1/actions/{UUID_PATH}/approve", path):
            return auth.APPROVER_ROLE, "approve"
        if re.fullmatch(rf"/v1/cases/{UUID_PATH}/fp-check", path):
            return auth.ANALYST_ROLE, "check the false-positive registry"
        if re.fullmatch(rf"/v1/fp/{UUID_PATH}/revoke", path):
            return auth.APPROVER_ROLE, "revoke false-positive verdicts"
        if path == "/v1/alerts":
            return auth.ANALYST_ROLE, "ingest alerts"
        if re.fullmatch(
            rf"/v1/cases/{UUID_PATH}/claims/{UUID_PATH}/verify", path
        ):
            return auth.ANALYST_ROLE, "verify claims"
        if path.endswith("/triage"):
            return auth.ANALYST_ROLE, "triage cases"
        if path.endswith("/investigations"):
            return auth.ANALYST_ROLE, "start investigations"
        if path.endswith("/actions"):
            return auth.ANALYST_ROLE, "propose actions"
        if path.endswith("/execute"):
            return auth.ANALYST_ROLE, "execute actions"
        if path.endswith("/rollback"):
            return auth.ANALYST_ROLE, "rollback actions"
        if path.endswith("/close"):
            return auth.ANALYST_ROLE, "close cases"
        return auth.ANALYST_ROLE, "mutate resources"

    def _authorize(self, method: str, path: str, trace_id: str) -> bool:
        if not self._authenticate(trace_id):
            return False
        if method == "POST" and re.fullmatch(
            rf"/v1/cases/{UUID_PATH}/investigate", path
        ):
            identity = getattr(self, "_identity")
            if identity.role not in {auth.ANALYST_ROLE, auth.APPROVER_ROLE}:
                self._error(
                    403,
                    "FORBIDDEN",
                    f"role {identity.role} is not allowed to investigate cases",
                    trace_id,
                )
                return False
            return True
        role, verb = self._required_role(method, path)
        if role == "any":
            return True
        identity = getattr(self, "_identity")
        if identity.role != role:
            self._error(
                403,
                "FORBIDDEN",
                f"role {identity.role} is not allowed to {verb}",
                trace_id,
            )
            return False
        return True

    def _read_json(self) -> dict:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise ValidationError("Content-Length is required")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValidationError("Content-Length must be an integer") from exc
        if length <= 0 or length > MAX_BODY:
            raise ValidationError("request body size is invalid")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"invalid JSON: {exc.msg}") from exc
        return data

    def _route_get(self, trace_id: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/healthz":
            try:
                conn = connect()
                try:
                    conn.execute("SELECT 1").fetchone()
                finally:
                    conn.close()
                self._send(
                    200,
                    {"status": "ok", "version": VERSION, "time": now_iso(), "db": "ok"},
                    trace_id,
                )
            except sqlite3.Error as exc:
                self._error(500, "INTERNAL", f"database unavailable: {exc}", trace_id)
            return

        if not self._authorize("GET", path, trace_id):
            return

        if path == "/v1/me":
            identity = getattr(self, "_identity")
            self._send(
                200,
                {
                    "actor_id": identity.actor_id,
                    "role": identity.role,
                    "source": "static",
                    "permissions": [],
                },
                trace_id,
            )
            return

        if path == "/v1/cases":
            self._list_cases(trace_id, parsed.query)
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_PATH})/audit/verify", path)
        if match:
            self._verify_audit(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_PATH})/audit", path)
        if match:
            self._list_audit(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_PATH})", path)
        if match:
            self._get_case(trace_id, match.group(1))
            return

        self._error(404, "NOT_FOUND", "route not found", trace_id)

    def _list_cases(self, trace_id: str, query: str) -> None:
        params = parse_qs(query)
        status = params.get("status", [None])[0]
        severity = params.get("severity", [None])[0]
        scenario_id = params.get("scenario_id", [None])[0]
        cursor = params.get("cursor", [None])[0]
        if status is not None and status not in CASE_STATUSES:
            self._error(400, "VALIDATION_ERROR", "invalid status", trace_id)
            return
        if severity is not None and severity not in SEVERITIES:
            self._error(400, "VALIDATION_ERROR", "invalid severity", trace_id)
            return
        offset = 0
        if cursor:
            try:
                offset = decode_cursor(cursor)
            except ValidationError as exc:
                self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
                return
        try:
            limit = int(params.get("limit", ["20"])[0])
        except ValueError:
            self._error(400, "VALIDATION_ERROR", "limit must be an integer", trace_id)
            return
        if limit < 1 or limit > 100:
            self._error(400, "VALIDATION_ERROR", "limit must be 1..100", trace_id)
            return

        clauses = []
        values: list[object] = []
        if status:
            clauses.append("status = ?")
            values.append(status)
        if severity:
            clauses.append("severity = ?")
            values.append(severity)
        if scenario_id:
            clauses.append("scenario_id = ?")
            values.append(scenario_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        conn = connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM cases {where} "
                "ORDER BY updated_at DESC, id ASC LIMIT ? OFFSET ?",
                (*values, limit, offset),
            ).fetchall()
            total_row = conn.execute(
                f"SELECT COUNT(*) AS n FROM cases {where}", tuple(values)
            ).fetchone()
            total = int(total_row["n"])
            payload: dict[str, object] = {
                "items": [case_dict(conn, row) for row in rows]
            }
            next_offset = offset + len(rows)
            if rows and next_offset < total:
                payload["next_cursor"] = encode_cursor(next_offset)
            self._send(200, payload, trace_id)
        finally:
            conn.close()

    def _get_case(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = parse_uuid(case_id, "case_id")
        except ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = connect()
        try:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
            if row is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            self._send(200, case_dict(conn, row), trace_id)
        finally:
            conn.close()

    def _list_audit(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = parse_uuid(case_id, "case_id")
        except ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = connect()
        try:
            if conn.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone() is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq ASC",
                (case_id,),
            ).fetchall()
            items = [
                {
                    "event_id": row["event_id"],
                    "trace_id": row["trace_id"],
                    "case_id": row["case_id"],
                    "event_seq": int(row["event_seq"]),
                    "actor": row["actor"],
                    "event_type": row["event_type"],
                    "occurred_at": row["occurred_at"],
                    "payload": json.loads(row["payload"]),
                    "prev_hash": row["prev_hash"],
                    "event_hash": row["event_hash"],
                }
                for row in rows
            ]
            self._send(
                200,
                {"items": items, "chain_valid": verify_chain(rows)},
                trace_id,
            )
        finally:
            conn.close()

    def _verify_audit(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = parse_uuid(case_id, "case_id")
        except ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = connect()
        try:
            if (
                conn.execute(
                    "SELECT 1 FROM cases WHERE id = ?", (case_id,)
                ).fetchone()
                is None
            ):
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq ASC",
                (case_id,),
            ).fetchall()
            valid = verify_chain(rows)
            self._send(
                200,
                {
                    "valid": valid,
                    "event_count": len(rows),
                    "head_hash": str(rows[-1]["event_hash"]) if rows else ZERO_HASH,
                    "checked_at": now_iso(),
                    "first_broken_seq": None if valid else _first_broken_seq(rows),
                },
                trace_id,
            )
        finally:
            conn.close()

    def _investigate_case(self, trace_id: str, case_id: str) -> None:
        from . import investigator

        try:
            case_id = parse_uuid(case_id, "case_id")
        except ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        identity = getattr(self, "_identity", None)
        actor = identity.actor_id if identity is not None else "service:investigator"
        conn = connect()
        try:
            try:
                summary = investigator.run_investigation(
                    conn, case_id, trace_id, actor
                )
            except investigator.InvestigationCaseNotFound:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            except investigator.InvestigationNoAlerts:
                self._error(
                    400,
                    "VALIDATION_ERROR",
                    "case has no alerts to investigate",
                    trace_id,
                )
                return
            except investigator.InvestigatorNotConfigured:
                self._error(
                    503,
                    "VALIDATION_ERROR",
                    "investigator not configured",
                    trace_id,
                )
                return
            except investigator.PlatformError as exc:
                self._error(
                    502,
                    "VALIDATION_ERROR",
                    f"platform unreachable: {exc.detail}",
                    trace_id,
                )
                return
            self._send(
                200,
                {
                    "case_id": case_id,
                    "trace_id": trace_id,
                    "investigation": summary,
                },
                trace_id,
            )
        finally:
            conn.close()

    def _route_post(self, trace_id: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if not self._authorize("POST", path, trace_id):
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_PATH})/investigate", path)
        if match:
            self._investigate_case(trace_id, match.group(1))
            return

        if path != "/v1/alerts":
            self._error(404, "NOT_FOUND", "route not found", trace_id)
            return

        try:
            alert = validate_alert(self._read_json())
        except ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return

        conn = connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT id, case_id FROM alerts WHERE source = ? AND dedup_key = ?",
                (alert["source"], alert["dedup_key"]),
            ).fetchone()
            if existing is not None:
                conn.execute("COMMIT")
                self._send(
                    202,
                    {
                        "alert_id": existing["id"],
                        "case_id": existing["case_id"],
                        "deduplicated": True,
                    },
                    trace_id,
                )
                return

            case_id = str(uuid.uuid4())
            timestamp = now_iso()
            conn.execute(
                "INSERT INTO cases "
                "(id, title, status, severity, scenario_id, created_at, updated_at) "
                "VALUES (?, ?, 'new', ?, NULL, ?, ?)",
                (
                    case_id,
                    f"{alert['source']}: {alert['title']}",
                    alert["severity"],
                    timestamp,
                    timestamp,
                ),
            )
            conn.execute(
                "INSERT INTO alerts "
                "(id, case_id, source, source_type, rule_id, title, description, "
                " severity, observed_at, ingested_at, raw_ref, dedup_key, payload, "
                " labels, taint) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    alert["alert_id"],
                    case_id,
                    alert["source"],
                    alert["source_type"],
                    alert["rule_id"],
                    alert["title"],
                    alert["description"],
                    alert["severity"],
                    alert["observed_at"],
                    timestamp,
                    alert["raw_ref"],
                    alert["dedup_key"],
                    canonical_json(alert),
                    canonical_json(alert["labels"]),
                    alert["taint"],
                ),
            )
            append_audit(
                conn,
                case_id,
                trace_id,
                "service:api",
                "case.created",
                {
                    "alert_id": alert["alert_id"],
                    "title": alert["title"],
                    "severity": alert["severity"],
                },
            )
            append_audit(
                conn,
                case_id,
                trace_id,
                "service:api",
                "alert.ingested",
                {
                    "alert_id": alert["alert_id"],
                    "source": alert["source"],
                    "source_type": alert["source_type"],
                    "dedup_key": alert["dedup_key"],
                    "severity": alert["severity"],
                    "observed_at": alert["observed_at"],
                    "raw_ref": alert["raw_ref"],
                },
            )
            conn.execute("COMMIT")
            if (
                os.environ.get("SOC_INVESTIGATION_AUTO") == "1"
                and (os.environ.get("SOC_LOGHUB_URL") or "").strip()
            ):
                from . import investigator as investigator_module

                auto_conn = connect()
                try:
                    investigator_module.run_investigation(
                        auto_conn,
                        case_id,
                        trace_id,
                        "service:investigator",
                    )
                except Exception as exc:
                    try:
                        if not getattr(exc, "audited", False):
                            investigator_module.record_failure(
                                auto_conn,
                                case_id,
                                trace_id,
                                "service:investigator",
                                str(exc),
                            )
                    except Exception as audit_exc:
                        print(
                            f"investigator: auto-trigger failure audit failed: "
                            f"{audit_exc}",
                            file=sys.stderr,
                        )
                finally:
                    auto_conn.close()
            self._send(
                202,
                {
                    "alert_id": alert["alert_id"],
                    "case_id": case_id,
                    "deduplicated": False,
                },
                trace_id,
            )
        except sqlite3.IntegrityError:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            existing = conn.execute(
                "SELECT id, case_id FROM alerts WHERE source = ? AND dedup_key = ?",
                (alert["source"], alert["dedup_key"]),
            ).fetchone()
            if existing is None:
                self._error(409, "CONFLICT", "alert id or dedup key conflict", trace_id)
            else:
                self._send(
                    202,
                    {
                        "alert_id": existing["id"],
                        "case_id": existing["case_id"],
                        "deduplicated": True,
                    },
                    trace_id,
                )
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def do_GET(self) -> None:
        trace_id = self._trace_id()
        try:
            self._route_get(trace_id)
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._error(500, "INTERNAL", str(exc), trace_id)

    def do_POST(self) -> None:
        trace_id = self._trace_id()
        try:
            self._route_post(trace_id)
        except Exception as exc:  # pragma: no cover - defensive boundary
            self._error(500, "INTERNAL", str(exc), trace_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC-Agent bare-metal smoke server")
    parser.add_argument("--host", default=os.environ.get("SOC_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SOC_PORT", "8080")))
    args = parser.parse_args()
    init_db()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.daemon_threads = True
    print(
        f"SOC-Agent bare server listening on http://{args.host}:{args.port} "
        f"db={db_backend.describe_target(DB_PATH)}",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", file=sys.stderr)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
