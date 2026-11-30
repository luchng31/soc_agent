"""Risk-tiered response action persistence and RTA transitions.

The executor is simulated in this slice: no firewall, EDR or host command is
called. The important property is that propose/approve/execute/rollback all
pass through deterministic policy checks and append to the same audit chain.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

from .evidence import open_w3_db
from . import fp_registry
from .rta import (
    approval_expiry,
    authorize,
    resolve_target,
)
from .server import (
    BASE_DIR,
    FP_SCHEMA_PATH,
    append_audit,
    canonical_json,
    migrate_action_idempotency,
    now_iso,
)

W5_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "003_actions.sql"


class ActionError(Exception):
    """Base error for risk-tiered response action operations."""

    reason = "action_error"


class ActionNotFound(ActionError):
    reason = "action_not_found"


class InvalidTransition(ActionError):
    reason = "invalid_transition"


class PolicyDenied(ActionError):
    reason = "policy_denied"

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


class CaseClosed(ActionError):
    reason = "case_closed"


class IdempotencyConflict(ActionError):
    reason = "idempotency_conflict"


def open_w5_db(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Initialize local bare-metal + evidence-model + risk-tiered response schemas and return an open SQLite connection."""
    conn = open_w3_db(db_path)
    init_action_schema(conn)
    return conn


def init_action_schema(conn: sqlite3.Connection) -> None:
    if getattr(conn, "is_postgres", False):
        return
    if not W5_SCHEMA_PATH.exists():
        raise RuntimeError(f"schema not found: {W5_SCHEMA_PATH}")
    if not FP_SCHEMA_PATH.exists():
        raise RuntimeError(f"schema not found: {FP_SCHEMA_PATH}")
    conn.executescript(W5_SCHEMA_PATH.read_text(encoding="utf-8"))
    conn.executescript(FP_SCHEMA_PATH.read_text(encoding="utf-8"))
    migrate_action_idempotency(conn)


@contextmanager
def _transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Use one transaction unless the caller already owns one."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


def _json_load(value: str | None, default: Any) -> Any:
    if value is None or value == "":
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON column: {value!r}") from exc


def _json_dump(value: Any, default: Any) -> str:
    return canonical_json(default if value is None else value)


def _row(conn: sqlite3.Connection, table: str, key: str, value: str) -> sqlite3.Row | None:
    if table not in {"cases", "claims", "actions"}:
        raise ValueError(f"unsupported table: {table}")
    key_column = {"cases": "id", "claims": "claim_id", "actions": "action_id"}[table]
    return conn.execute(
        f"SELECT * FROM {table} WHERE {key_column} = ?", (value,)
    ).fetchone()


def _approval_for(
    conn: sqlite3.Connection, action_id: str
) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM approvals WHERE action_id = ? "
        "ORDER BY decided_at DESC, approval_id DESC LIMIT 1",
        (action_id,),
    ).fetchone()


def approval_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "approval_id": row["approval_id"],
        "status": row["decision"],
        "decision": row["decision"],
        "approver": row["approver"],
        "reason": row["reason"],
        "evidence_snapshot_hash": row["evidence_snapshot_hash"],
        "decided_at": row["decided_at"],
        "expires_at": row["expires_at"],
    }


def action_dict(
    row: sqlite3.Row, approval: sqlite3.Row | None = None
) -> dict[str, Any]:
    item = dict(row)
    item["target"] = _json_load(row["target"], {})
    item["params"] = _json_load(row["params"], {})
    item["rollback_plan"] = _json_load(row["rollback_plan"], None)
    item["dry_run"] = _json_load(row["dry_run"], None)
    item["approval"] = approval_dict(approval)
    return item


def get_action(conn: sqlite3.Connection, action_id: str) -> dict[str, Any] | None:
    row = _row(conn, "actions", "action_id", action_id)
    if row is None:
        return None
    return action_dict(row, _approval_for(conn, action_id))


def list_actions(conn: sqlite3.Connection, case_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM actions WHERE case_id = ? ORDER BY created_at, action_id",
        (case_id,),
    ).fetchall()
    return [action_dict(row, _approval_for(conn, row["action_id"])) for row in rows]


def _require_context(
    conn: sqlite3.Connection, case_id: str, claim_id: str
) -> tuple[sqlite3.Row, sqlite3.Row]:
    case = _row(conn, "cases", "id", case_id)
    if case is None:
        raise ActionNotFound(f"case not found: {case_id}")
    claim = _row(conn, "claims", "claim_id", claim_id)
    if claim is None:
        raise ActionNotFound(f"claim not found: {claim_id}")
    if claim["case_id"] != case_id:
        raise ValueError("claim does not belong to case")
    return case, claim


def _payload_hash(spec: Mapping[str, Any], target: Mapping[str, Any]) -> str:
    payload = {
        "claim_id": str(spec.get("claim_id", "")),
        "action_type": str(spec.get("action_type", "")),
        "risk_tier": str(spec.get("risk_tier", "")),
        "target": dict(target),
        "params": dict(spec.get("params") or {}),
        "rollback_plan": spec.get("rollback_plan"),
        "dry_run": spec.get("dry_run"),
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _audit_denied(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str,
    action_id: str,
    operation: str,
    reason: str,
) -> None:
    append_audit(
        conn,
        case_id,
        trace_id,
        "service:rta",
        "policy.denied",
        {
            "action_id": action_id,
            "operation": operation,
            "reason": reason,
        },
    )


def _platform_source_groups(
    conn: sqlite3.Connection, case_id: str, claim_id: str
) -> list[str]:
    """Distinct source groups backing the claim (L1/L2 gate input)."""
    rows = conn.execute(
        "SELECT DISTINCT e.source_group AS source_group "
        "FROM claim_evidence ce JOIN evidence e ON e.evidence_id = ce.evidence_id "
        "WHERE ce.claim_id = ? AND e.case_id = ? ORDER BY e.source_group",
        (claim_id, case_id),
    ).fetchall()
    return [str(row["source_group"]) for row in rows]


def _apply_policy_decision(
    decision: Mapping[str, Any],
    policy_decision: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Overlay an external policy engine (OPA) on the Python RTA decision.

    OPA is a restrictive extra gate: an explicit deny always wins, while an
    allow never overrides a Python-side denial.  The original decision is kept
    under ``python`` and the external result under ``opa`` for auditability.
    """
    if policy_decision is None:
        return dict(decision)
    external = dict(policy_decision)
    merged = dict(decision)
    merged["python"] = dict(decision)
    merged["opa"] = external
    if not bool(external.get("allow")):
        merged["allow"] = False
        merged["reason"] = f"opa:{external.get('reason') or 'denied'}"
    return merged


def propose_action(
    conn: sqlite3.Connection,
    case_id: str,
    spec: Mapping[str, Any],
    trace_id: str = "w5",
    policy_decision: Mapping[str, Any] | None = None,
    auto_execute: bool = True,
) -> dict[str, Any]:
    """Persist a proposed action and return its initial status.

    L0/L1 become ``approved``.  L2 defaults to ``pending_approval``; it is
    auto-approved only when the claim is verified and its supporting evidence
    spans at least ``SOC_L2_MIN_PLATFORM_GROUPS`` distinct source groups, in
    which case policy records a synthetic ``policy:rta`` approval and executes
    immediately.  Confidence is not an authorization input.  L3 and policy
    violations become ``blocked_by_policy``.  An active false-positive verdict
    downgrades auto-eligible L2 to human approval and blocks agent-originated
    proposals entirely.
    """
    requested_by = str(spec.get("requested_by", "agent:responder")).strip()
    idempotency_key = str(spec.get("idempotency_key", "")).strip()
    if len(idempotency_key) < 8:
        raise ValueError("idempotency_key must be at least 8 characters")
    case, claim = _require_context(conn, case_id, str(spec.get("claim_id", "")))
    claim = dict(claim)
    claim["platform_source_groups"] = _platform_source_groups(
        conn, case_id, str(claim["claim_id"])
    )
    snapshot = case["evidence_snapshot_hash"]
    if not snapshot:
        raise ValueError("case has no evidence snapshot")
    if case["status"] == "closed":
        raise CaseClosed(f"case {case_id} is closed")

    target = resolve_target(spec.get("target"))
    action_type = str(spec.get("action_type", "")).strip()
    risk_tier = str(spec.get("risk_tier", "")).strip()
    if not action_type:
        raise ValueError("action_type is required")
    if risk_tier not in {"L0", "L1", "L2", "L3"}:
        raise ValueError("risk_tier must be L0, L1, L2 or L3")
    payload_hash = _payload_hash(spec, target)

    with _transaction(conn):
        existing = conn.execute(
            "SELECT * FROM actions WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if existing is not None:
            if existing["case_id"] != case_id:
                raise IdempotencyConflict(
                    "idempotency key is already in use by another case"
                )
            if (existing["payload_hash"] or "") != payload_hash:
                raise IdempotencyConflict(
                    "idempotency key replay with a different request body"
                )
            result = action_dict(existing, _approval_for(conn, existing["action_id"]))
            result["deduplicated"] = True
            return result

        action_id = str(uuid.uuid4())
        action = {
            "action_id": action_id,
            "case_id": case_id,
            "claim_id": claim["claim_id"],
            "action_type": action_type,
            "risk_tier": risk_tier,
            "target": target,
            "params": dict(spec.get("params") or {}),
            "rollback_plan": spec.get("rollback_plan"),
            "status": "proposed",
            "requested_by": requested_by,
            "idempotency_key": idempotency_key,
            "evidence_snapshot_hash": snapshot,
            "dry_run": spec.get("dry_run"),
        }
        decision = authorize("propose", action, claim, case)
        fp_active = fp_registry.has_active_fp(conn, case_id)
        if decision["allow"] and requested_by.startswith("agent:") and fp_active:
            decision = {"allow": False, "reason": "known_false_positive_active"}
        elif decision["allow"] and decision["reason"] == "l2_auto_evidence_groups" and fp_active:
            decision = {"allow": True, "reason": "l2_pending_approval_fp_active"}
        decision = _apply_policy_decision(decision, policy_decision)
        if not decision["allow"]:
            action["status"] = "blocked_by_policy"
        elif decision["reason"] == "l2_auto_evidence_groups":
            action["status"] = "approved"
        elif risk_tier == "L2":
            action["status"] = "pending_approval"
        else:
            action["status"] = "approved"

        timestamp = now_iso()
        conn.execute(
            "INSERT INTO actions "
            "(action_id, case_id, claim_id, action_type, risk_tier, target, "
            " params, rollback_plan, status, requested_by, idempotency_key, "
            " payload_hash, evidence_snapshot_hash, dry_run, error, "
            " created_at, updated_at, executed_at, rolled_back_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, "
            " NULL, NULL)",
            (
                action["action_id"],
                action["case_id"],
                action["claim_id"],
                action["action_type"],
                action["risk_tier"],
                canonical_json(action["target"]),
                canonical_json(action["params"]),
                _json_dump(action["rollback_plan"], None),
                action["status"],
                action["requested_by"],
                action["idempotency_key"],
                payload_hash,
                action["evidence_snapshot_hash"],
                _json_dump(action["dry_run"], None),
                timestamp,
                timestamp,
            ),
        )
        append_audit(
            conn,
            case_id,
            trace_id,
            requested_by,
            "action.proposed",
            {
                "action_id": action["action_id"],
                "action_type": action["action_type"],
                "risk_tier": action["risk_tier"],
                "status": action["status"],
                "policy": decision,
            },
        )
        if not decision["allow"]:
            _audit_denied(
                conn,
                case_id,
                trace_id,
                action["action_id"],
                "propose",
                decision["reason"],
            )
        if (
            action["status"] == "approved"
            and decision["reason"] == "l2_auto_evidence_groups"
        ):
            approval_id = str(uuid.uuid4())
            decided = datetime.now(timezone.utc)
            expires_at = approval_expiry(decided)
            conn.execute(
                "INSERT INTO approvals "
                "(approval_id, action_id, decision, approver, reason, "
                " evidence_snapshot_hash, decided_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    approval_id,
                    action["action_id"],
                    "approved",
                    "policy:rta",
                    decision["reason"],
                    snapshot,
                    decided.isoformat(),
                    expires_at,
                ),
            )
            append_audit(
                conn,
                case_id,
                trace_id,
                "policy:rta",
                "approval.recorded",
                {
                    "action_id": action["action_id"],
                    "approval_id": approval_id,
                    "decision": "approved",
                    "auto": True,
                    "evidence_snapshot_hash": snapshot,
                    "expires_at": expires_at,
                },
            )
            if auto_execute:
                executed = execute_action(
                    conn,
                    action["action_id"],
                    actor="agent:responder",
                    trace_id=trace_id,
                )
                executed["deduplicated"] = False
                executed["policy"] = decision
                return executed
        result = action_dict(
            _row(conn, "actions", "action_id", action["action_id"]),
            _approval_for(conn, action["action_id"]),
        )
        result["deduplicated"] = False
        result["policy"] = decision
        return result


def approve_action(
    conn: sqlite3.Connection,
    action_id: str,
    approver: str,
    decision: str,
    evidence_snapshot_hash: str,
    reason: str = "",
    trace_id: str = "w5",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Approve or reject a pending L2 action.

    The approver must differ from the requester; approval is bound to the
    current evidence snapshot and expires after 30 minutes.
    """
    if decision not in {"approved", "rejected"}:
        raise ValueError("decision must be approved or rejected")
    approver = str(approver).strip()
    if not approver:
        raise ValueError("approver is required")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("approve_action requires a timezone-aware now")

    with _transaction(conn):
        action = _row(conn, "actions", "action_id", action_id)
        if action is None:
            raise ActionNotFound(action_id)
        case = _row(conn, "cases", "id", action["case_id"])
        if case is None:
            raise ActionNotFound(f"case not found: {action['case_id']}")
        if case["status"] == "closed":
            _audit_denied(
                conn, case["id"], trace_id, action_id, "approve", "case_closed"
            )
            raise CaseClosed("case is closed")
        if action["status"] != "pending_approval":
            raise InvalidTransition(
                f"action {action_id} is {action['status']}, not pending_approval"
            )
        if approver == action["requested_by"]:
            _audit_denied(
                conn, action["case_id"], trace_id, action_id, "approve",
                "approver_is_requester",
            )
            raise PolicyDenied("approver_is_requester")

        current_snapshot = case["evidence_snapshot_hash"]
        if (
            evidence_snapshot_hash != current_snapshot
            or action["evidence_snapshot_hash"] != current_snapshot
        ):
            _audit_denied(
                conn, action["case_id"], trace_id, action_id, "approve",
                "evidence_snapshot_mismatch",
            )
            raise PolicyDenied("evidence_snapshot_mismatch")

        approval_id = str(uuid.uuid4())
        decided_at = now.isoformat()
        expires_at = approval_expiry(now) if decision == "approved" else None
        conn.execute(
            "INSERT INTO approvals "
            "(approval_id, action_id, decision, approver, reason, "
            " evidence_snapshot_hash, decided_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                approval_id,
                action_id,
                decision,
                approver,
                reason[:2000],
                evidence_snapshot_hash,
                decided_at,
                expires_at,
            ),
        )
        new_status = "approved" if decision == "approved" else "rejected"
        conn.execute(
            "UPDATE actions SET status = ?, updated_at = ? WHERE action_id = ?",
            (new_status, now_iso(), action_id),
        )
        append_audit(
            conn,
            action["case_id"],
            trace_id,
            approver,
            "approval.recorded",
            {
                "action_id": action_id,
                "approval_id": approval_id,
                "decision": decision,
                "evidence_snapshot_hash": evidence_snapshot_hash,
                "expires_at": expires_at,
            },
        )
        result = get_action(conn, action_id)
        if result is None:
            raise ActionNotFound(action_id)
        return result


def execute_action(
    conn: sqlite3.Connection,
    action_id: str,
    actor: str = "service:executor",
    trace_id: str = "w5",
    now: datetime | None = None,
    dry_run: bool = False,
    policy_decision: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Run the simulated executor after a fresh policy check."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("execute_action requires a timezone-aware now")

    with _transaction(conn):
        action_row = _row(conn, "actions", "action_id", action_id)
        if action_row is None:
            raise ActionNotFound(action_id)
        case = _row(conn, "cases", "id", action_row["case_id"])
        claim = _row(conn, "claims", "claim_id", action_row["claim_id"])
        if case is None or claim is None:
            raise ActionNotFound("case or claim missing")
        if case["status"] == "closed":
            _audit_denied(
                conn, case["id"], trace_id, action_id, "execute", "case_closed"
            )
            raise CaseClosed("case is closed")
        approval_row = _approval_for(conn, action_id)
        action = action_dict(action_row, approval_row)
        decision = authorize(
            "execute",
            action,
            claim,
            case,
            action["approval"],
            now,
        )
        decision = _apply_policy_decision(decision, policy_decision)
        if not decision["allow"]:
            _audit_denied(
                conn, action["case_id"], trace_id, action_id, "execute",
                decision["reason"],
            )
            raise PolicyDenied(decision["reason"])

        if dry_run:
            conn.execute(
                "UPDATE actions SET dry_run = ?, updated_at = ? WHERE action_id = ?",
                (canonical_json({"requested": True, "ok": True}), now_iso(), action_id),
            )
            result = get_action(conn, action_id)
            if result is None:
                raise ActionNotFound(action_id)
            result["dry_run_only"] = True
            return result

        timestamp = now.isoformat()
        conn.execute(
            "UPDATE actions SET status = 'executed', updated_at = ?, "
            " executed_at = ?, dry_run = ? WHERE action_id = ?",
            (now_iso(), timestamp, canonical_json({"requested": False}), action_id),
        )
        append_audit(
            conn,
            action["case_id"],
            trace_id,
            actor,
            "action.executed",
            {
                "action_id": action_id,
                "action_type": action["action_type"],
                "risk_tier": action["risk_tier"],
                "policy": decision,
                "simulated": True,
            },
        )
        result = get_action(conn, action_id)
        if result is None:
            raise ActionNotFound(action_id)
        return result


def rollback_action(
    conn: sqlite3.Connection,
    action_id: str,
    actor: str = "service:executor",
    reason: str = "",
    idempotency_key: str = "",
    trace_id: str = "w5",
) -> dict[str, Any]:
    """Mark a simulated action as rolled back; no real side effect exists."""
    if not idempotency_key or len(idempotency_key) < 8:
        raise ValueError("rollback idempotency_key must be at least 8 characters")
    with _transaction(conn):
        action = _row(conn, "actions", "action_id", action_id)
        if action is None:
            raise ActionNotFound(action_id)
        case = _row(conn, "cases", "id", action["case_id"])
        if case is None:
            raise ActionNotFound(f"case not found: {action['case_id']}")
        if case["status"] == "closed":
            _audit_denied(
                conn, case["id"], trace_id, action_id, "rollback", "case_closed"
            )
            raise CaseClosed("case is closed")
        if (
            action["status"] == "rolled_back"
            and action["rollback_key"]
            and action["rollback_key"] == idempotency_key
        ):
            result = get_action(conn, action_id)
            if result is None:
                raise ActionNotFound(action_id)
            result["deduplicated"] = True
            return result
        if action["status"] not in {"executed", "failed"}:
            raise InvalidTransition(
                f"action {action_id} is {action['status']}, not executable/rollbackable"
            )
        if not _json_load(action["rollback_plan"], None):
            raise InvalidTransition("action has no rollback plan")
        timestamp = now_iso()
        conn.execute(
            "UPDATE actions SET status = 'rolled_back', updated_at = ?, "
            " rolled_back_at = ?, rollback_key = ? WHERE action_id = ?",
            (timestamp, timestamp, idempotency_key, action_id),
        )
        append_audit(
            conn,
            action["case_id"],
            trace_id,
            actor,
            "action.rolled_back",
            {
                "action_id": action_id,
                "reason": reason,
                "idempotency_key": idempotency_key,
                "simulated": True,
            },
        )
        result = get_action(conn, action_id)
        if result is None:
            raise ActionNotFound(action_id)
        return result
