"""Deterministic recovery transitions for the multi-agent graph."""

from __future__ import annotations

from typing import Any

from app_bare import server as core


def mark_needs_human(
    conn: Any,
    case_id: str,
    trace_id: str,
    actor: str,
    reason: str,
) -> bool:
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT status FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is None:
            conn.execute("ROLLBACK")
            return False
        current = str(row["status"])
        if current in {"needs_human", "closed"}:
            conn.execute("ROLLBACK")
            return False
        updated = conn.execute(
            "UPDATE cases SET status = 'needs_human', updated_at = ?, "
            " state_version = state_version + 1 "
            "WHERE id = ? AND status = ?",
            (core.now_iso(), case_id, current),
        )
        if updated.rowcount != 1:
            conn.execute("ROLLBACK")
            return False
        core.append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "case.status_changed",
            {
                "from": current,
                "to": "needs_human",
                "reason": reason[:500],
            },
        )
        conn.execute("COMMIT")
        return True
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
