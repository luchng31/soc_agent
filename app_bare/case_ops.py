"""Case ownership, SLA, tags and analyst comments."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from .server import append_audit, canonical_json, case_dict, now_iso

_UNSET = object()
MAX_ASSIGNEE = 128
MAX_SLA = 40
MAX_TAGS = 20
MAX_TAG = 64
MAX_COMMENT = 4000


class CaseOpsError(ValueError):
    pass


class CaseNotFound(CaseOpsError):
    pass


def _normalize_assignee(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise CaseOpsError("assignee must be a string or null")
    text = value.strip()
    if not text:
        return None
    if len(text) > MAX_ASSIGNEE:
        raise CaseOpsError(f"assignee exceeds {MAX_ASSIGNEE} characters")
    return text


def _normalize_sla(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise CaseOpsError("sla_due_at must be an ISO-8601 string or null")
    text = value.strip()
    if not text:
        return None
    if len(text) > MAX_SLA:
        raise CaseOpsError(f"sla_due_at exceeds {MAX_SLA} characters")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CaseOpsError("sla_due_at must be ISO-8601") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (
        parsed.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _normalize_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise CaseOpsError("tags must be a list of strings or null")
    if len(value) > MAX_TAGS:
        raise CaseOpsError(f"tags exceeds {MAX_TAGS} items")
    tags: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise CaseOpsError("each tag must be a string")
        tag = item.strip()
        if not tag:
            continue
        if len(tag) > MAX_TAG:
            raise CaseOpsError(f"tag exceeds {MAX_TAG} characters")
        tags.append(tag)
    return sorted(set(tags))


def _case_row(conn: Any, case_id: str) -> Any:
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise CaseNotFound("case not found")
    return row


def update_case(
    conn: Any,
    case_id: str,
    *,
    actor: str,
    trace_id: str,
    assignee: Any = _UNSET,
    sla_due_at: Any = _UNSET,
    tags: Any = _UNSET,
) -> dict[str, Any]:
    _case_row(conn, case_id)
    fields: dict[str, Any] = {}
    if assignee is not _UNSET:
        fields["assignee"] = _normalize_assignee(assignee)
    if sla_due_at is not _UNSET:
        fields["sla_due_at"] = _normalize_sla(sla_due_at)
    if tags is not _UNSET:
        fields["tags"] = canonical_json(_normalize_tags(tags))
    if not fields:
        return case_dict(conn, _case_row(conn, case_id))

    conn.execute("BEGIN IMMEDIATE")
    try:
        timestamp = now_iso()
        assignments = ", ".join(f"{name} = ?" for name in fields)
        updated = conn.execute(
            f"UPDATE cases SET {assignments}, updated_at = ? WHERE id = ?",
            (*fields.values(), timestamp, case_id),
        )
        if updated.rowcount != 1:
            raise CaseNotFound("case not found")
        payload: dict[str, Any] = {"fields": sorted(fields)}
        if "assignee" in fields:
            payload["assignee"] = fields["assignee"]
        if "sla_due_at" in fields:
            payload["sla_due_at"] = fields["sla_due_at"]
        if "tags" in fields:
            payload["tags"] = json.loads(fields["tags"])
        append_audit(conn, case_id, trace_id, actor, "case.updated", payload)
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    return case_dict(conn, _case_row(conn, case_id))


def add_comment(
    conn: Any,
    case_id: str,
    *,
    author: str,
    body: Any,
    trace_id: str,
) -> dict[str, Any]:
    _case_row(conn, case_id)
    if not isinstance(body, str):
        raise CaseOpsError("comment body must be a string")
    text = body.strip()
    if not text:
        raise CaseOpsError("comment body is required")
    if len(text) > MAX_COMMENT:
        raise CaseOpsError(f"comment exceeds {MAX_COMMENT} characters")
    comment_id = str(uuid.uuid4())
    timestamp = now_iso()
    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            "INSERT INTO case_comments (id, case_id, author, body, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (comment_id, case_id, author, text, timestamp),
        )
        conn.execute(
            "UPDATE cases SET updated_at = ? WHERE id = ?",
            (timestamp, case_id),
        )
        append_audit(
            conn,
            case_id,
            trace_id,
            author,
            "case.comment_added",
            {
                "comment_id": comment_id,
                "author": author,
                "body_length": len(text),
            },
        )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    return {
        "comment_id": comment_id,
        "case_id": case_id,
        "author": author,
        "body": text,
        "created_at": timestamp,
    }


def list_comments(conn: Any, case_id: str) -> list[dict[str, Any]]:
    _case_row(conn, case_id)
    rows = conn.execute(
        "SELECT id, author, body, created_at FROM case_comments "
        "WHERE case_id = ? ORDER BY created_at ASC, id ASC",
        (case_id,),
    ).fetchall()
    return [
        {
            "comment_id": row["id"],
            "author": row["author"],
            "body": row["body"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]
