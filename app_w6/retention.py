"""Safe retention job: redact raw payloads and tool error text.

Retention never deletes cases, alerts or audit events.  It removes the raw
alert JSON body (keeping the normalized alert columns and ``raw_ref``), clears
old tool error text, and records every run in ``retention_runs``.  Audit events
for closed cases stay append-only and keep the retention decision.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from app_bare import api_views
from app_bare import server as core


@dataclass(frozen=True)
class RetentionPolicy:
    closed_case_days: int = 90
    tool_error_days: int = 30
    batch_size: int = 500

    @classmethod
    def from_settings(cls, settings: Any) -> "RetentionPolicy":
        return cls(
            closed_case_days=max(int(settings.retention_closed_case_days), 0),
            tool_error_days=max(int(settings.retention_tool_error_days), 0),
            batch_size=max(int(settings.retention_batch_size), 1),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iso(value: datetime) -> str:
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _cutoff(days: int) -> str:
    return _iso(datetime.now(timezone.utc) - timedelta(days=days))


def _count(conn: Any, sql: str, params: tuple[Any, ...]) -> int:
    row = conn.execute(sql, params).fetchone()
    return int(row["n"]) if row is not None else 0


def _selected_cases(conn: Any, cutoff: str, limit: int) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, closed_at FROM cases "
        "WHERE status = 'closed' AND closed_at IS NOT NULL AND closed_at < ? "
        "ORDER BY closed_at ASC, id ASC LIMIT ?",
        (cutoff, limit),
    ).fetchall()
    return [{"case_id": str(row["id"]), "closed_at": row["closed_at"]} for row in rows]


def _alert_count(conn: Any, case_id: str) -> int:
    return _count(
        conn,
        "SELECT COUNT(*) AS n FROM alerts "
        "WHERE case_id = ? AND payload NOT LIKE ?",
        (case_id, '%"redacted":true%'),
    )


def _object_store_delete(objects: Any, case_id: str) -> int:
    if objects is None or not getattr(objects, "enabled", False):
        return 0
    return int(objects.delete_prefix(objects.settings.minio_bucket, f"alerts/{case_id}/"))


def _archive_case(conn: Any, objects: Any, case_id: str) -> str | None:
    if objects is None or not getattr(objects, "enabled", False):
        return None
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        return None
    report = api_views.case_report(conn, row)
    data = core.canonical_json(report).encode("utf-8")
    return objects.put_bytes(
        objects.settings.minio_report_bucket,
        f"retention/{case_id}.json",
        data,
        "application/json",
    )


def run_retention(
    conn: Any,
    policy: RetentionPolicy,
    *,
    actor: str,
    dry_run: bool = True,
    object_store: Any = None,
) -> dict[str, Any]:
    run_id = str(uuid.uuid4())
    closed_cutoff = _cutoff(policy.closed_case_days)
    tool_cutoff = _cutoff(policy.tool_error_days)
    cases = _selected_cases(conn, closed_cutoff, policy.batch_size)
    per_case = [
        {"case_id": item["case_id"], "alerts": _alert_count(conn, item["case_id"])}
        for item in cases
    ]
    alerts_redacted = sum(item["alerts"] for item in per_case)
    tool_errors = _count(
        conn,
        "SELECT COUNT(*) AS n FROM tool_calls "
        "WHERE created_at < ? AND error IS NOT NULL",
        (tool_cutoff,),
    )
    summary: dict[str, Any] = {
        "run_id": run_id,
        "dry_run": bool(dry_run),
        "policy": policy.to_dict(),
        "closed_cases": len(cases),
        "alerts_redacted": alerts_redacted,
        "tool_errors_redacted": tool_errors,
        "archived_cases": 0,
        "archive_errors": [],
        "raw_objects_deleted": 0,
        "object_store_errors": [],
    }
    archived: dict[str, str] = {}
    archive_enabled = object_store is not None and bool(
        getattr(object_store, "enabled", False)
    )
    if not dry_run and archive_enabled:
        for item in per_case:
            try:
                ref = _archive_case(conn, object_store, item["case_id"])
                if ref:
                    archived[item["case_id"]] = ref
            except Exception as exc:
                summary["archive_errors"].append(
                    {"case_id": item["case_id"], "error": str(exc)}
                )
        summary["archived_cases"] = len(archived)
    if dry_run:
        return summary

    trace_id = f"retention:{run_id}"
    summary["alerts_redacted"] = 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        for item in per_case:
            if archive_enabled and item["case_id"] not in archived:
                continue
            if item["alerts"]:
                redacted = conn.execute(
                    "UPDATE alerts SET payload = ? "
                    "WHERE case_id = ? AND payload NOT LIKE ?",
                    (
                        core.canonical_json(
                            {"redacted": True, "reason": "retention"}
                        ),
                        item["case_id"],
                        '%"redacted":true%',
                    ),
                )
                summary["alerts_redacted"] += int(redacted.rowcount)
                core.append_audit(
                    conn,
                    item["case_id"],
                    trace_id,
                    actor,
                    "case.retention_applied",
                    {
                        "run_id": run_id,
                        "alerts_redacted": int(redacted.rowcount),
                        "policy": policy.to_dict(),
                    },
                )
        if tool_errors:
            conn.execute(
                "UPDATE tool_calls SET error = NULL "
                "WHERE created_at < ? AND error IS NOT NULL",
                (tool_cutoff,),
            )
        summary["summary_json"] = core.canonical_json(summary)
        conn.execute(
            "INSERT INTO retention_runs "
            "(run_id, actor, dry_run, policy_json, summary_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                run_id,
                actor,
                bool(dry_run),
                core.canonical_json(policy.to_dict()),
                summary["summary_json"],
                core.now_iso(),
            ),
        )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise

    deleted = 0
    errors: list[dict[str, str]] = []
    for item in per_case:
        try:
            deleted += _object_store_delete(object_store, item["case_id"])
        except Exception as exc:
            errors.append({"case_id": item["case_id"], "error": str(exc)})
    summary["raw_objects_deleted"] = deleted
    summary["object_store_errors"] = errors
    summary.pop("summary_json", None)
    try:
        conn.execute(
            "UPDATE retention_runs SET summary_json = ? WHERE run_id = ?",
            (core.canonical_json(summary), run_id),
        )
    except Exception as exc:
        summary["object_store_errors"].append(
            {"case_id": "retention_runs", "error": str(exc)}
        )
    return summary
