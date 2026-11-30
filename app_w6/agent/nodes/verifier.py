"""Verifier node: persist ClaimDrafts and run the deterministic CEV check."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from app_bare import cev
from app_bare import evidence as evidence_mod

from ...config import Settings
from ..budget import Budget, BudgetExceeded
from ..runtime import (
    CaseTransitionConflict,
    persist_node,
    start_node,
    transition_case,
)
from .common import case_row

VERIFIER_AGENT = "verifier"
VERIFIER_NODE = "verifier"
VERIFIER_PROMPT_VERSION = "verifier-cev"

CASE_WINDOW_BEFORE = timedelta(hours=1)
CASE_WINDOW_AFTER = timedelta(minutes=5)


class VerifierError(RuntimeError):
    pass


def _claim_id(case_id: str, claim_key: str) -> str:
    return str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"soc-agent:{case_id}:claim:{claim_key}",
        )
    )


def _validate_evidence(conn: Any, case_id: str, evidence_ids: list[str]) -> None:
    if not evidence_ids:
        return
    placeholders = ",".join("?" for _ in evidence_ids)
    rows = conn.execute(
        f"SELECT evidence_id FROM evidence WHERE case_id = ? "
        f"AND evidence_id IN ({placeholders})",
        (case_id, *evidence_ids),
    ).fetchall()
    found = {str(row["evidence_id"]) for row in rows}
    missing = [item for item in evidence_ids if item not in found]
    if missing:
        raise VerifierError(f"evidence outside case: {missing}")


def _iso(value: datetime) -> str:
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _claim_snapshot(conn: Any, claim_id: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT claim_type, text, confidence, status FROM claims "
        "WHERE claim_id = ?",
        (claim_id,),
    ).fetchone()
    if row is None:
        return {}
    entities = [
        str(item["entity_key"])
        for item in conn.execute(
            "SELECT entity_key FROM claim_entities WHERE claim_id = ? "
            "ORDER BY entity_key",
            (claim_id,),
        ).fetchall()
    ]
    window = conn.execute(
        "SELECT not_before, not_after FROM claim_time_windows WHERE claim_id = ?",
        (claim_id,),
    ).fetchone()
    return {
        "claim_type": str(row["claim_type"]),
        "text": str(row["text"]),
        "confidence": float(row["confidence"]),
        "entities": entities,
        "time_window": (
            {
                "not_before": str(window["not_before"]),
                "not_after": str(window["not_after"]),
            }
            if window is not None
            else None
        ),
    }


def _case_window(
    conn: Any, case_id: str, now: datetime
) -> tuple[datetime, datetime]:
    case = conn.execute(
        "SELECT created_at FROM cases WHERE id = ?", (case_id,)
    ).fetchone()
    if case is None:
        raise VerifierError("case not found")
    created = evidence_mod.parse_iso(str(case["created_at"]))
    row = conn.execute(
        "SELECT MIN(observed_at) AS lo, MAX(observed_at) AS hi "
        "FROM alerts WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    lower_anchor = created
    upper_anchor = created
    if row is not None and row["lo"]:
        lower_anchor = min(lower_anchor, evidence_mod.parse_iso(str(row["lo"])))
    if row is not None and row["hi"]:
        upper_anchor = max(upper_anchor, evidence_mod.parse_iso(str(row["hi"])))
    return (
        lower_anchor - CASE_WINDOW_BEFORE,
        max(upper_anchor, now) + CASE_WINDOW_AFTER,
    )


def _clamp_window(
    conn: Any,
    case_id: str,
    window: dict[str, Any] | None,
    now: datetime,
) -> tuple[dict[str, str] | None, bool]:
    if not window:
        return None, False
    try:
        not_before = evidence_mod.parse_iso(str(window["not_before"]))
        not_after = evidence_mod.parse_iso(str(window["not_after"]))
    except (KeyError, ValueError) as exc:
        raise VerifierError(f"invalid claim time_window: {exc}") from exc
    if not_before > not_after:
        raise VerifierError("claim time_window start is after end")
    lower, upper = _case_window(conn, case_id, now)
    clamped_before = max(not_before, lower)
    clamped_after = min(not_after, upper)
    if clamped_before > clamped_after:
        raise VerifierError("claim time_window is outside the case window")
    clamped = clamped_before != not_before or clamped_after != not_after
    return {
        "not_before": _iso(clamped_before),
        "not_after": _iso(clamped_after),
    }, clamped


def _feedback(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in results:
        if item.get("status") == "supported":
            continue
        checks = item.get("checks") or []
        entry: dict[str, Any] = {
            "claim_id": item.get("claim_id"),
            "claim_key": item.get("claim_key"),
            "status": item.get("status"),
            "failed_checks": [
                str(check.get("name"))
                for check in checks
                if not check.get("passed")
            ][:8],
        }
        if item.get("reason"):
            entry["reason"] = str(item["reason"])[:300]
        out.append(entry)
    return out[:6]


def _transition_back_to_investigating(
    conn: Any, case_id: str, trace_id: str, actor: str
) -> str | None:
    try:
        transition_case(
            conn,
            case_id,
            from_statuses=("investigating", "verifying"),
            to_status="investigating",
            trace_id=trace_id,
            actor=actor,
            reason="reinvestigate",
        )
        return None
    except CaseTransitionConflict as exc:
        return str(exc)


def run_verifier(
    conn: Any,
    settings: Settings,
    case_id: str,
    trace_id: str,
    actor: str,
    claim_drafts: list[dict[str, Any]],
    step: int = 1,
    budget: Budget | None = None,
    rounds: int = 0,
    max_rounds: int | None = None,
) -> dict[str, Any]:
    budget = budget or Budget.from_settings(settings)
    if max_rounds is None:
        max_rounds = int(getattr(settings, "agent_max_reinvestigations", 1))
    max_rounds = max(int(max_rounds), 0)
    rounds = max(int(rounds), 0)
    try:
        budget.check()
    except BudgetExceeded as exc:
        return {
            "stop_reason": f"budget:{exc.reason}",
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step,
        }

    run = start_node(
        conn,
        case_id=case_id,
        trace_id=trace_id,
        actor=actor,
        node=VERIFIER_NODE,
        agent=VERIFIER_AGENT,
        step=step,
        model=settings.llm_model,
        prompt_version=VERIFIER_PROMPT_VERSION,
    )

    if not claim_drafts:
        if rounds < max_rounds:
            failure = _transition_back_to_investigating(
                conn, case_id, trace_id, actor
            )
            if failure is not None:
                persist_node(conn, run, status="failed", error=VerifierError(failure))
                return {
                    "stop_reason": "verifier_failed",
                    "error": failure[:500],
                    "phase": "stopped",
                    "budget": budget.to_state(),
                    "step": step + 1,
                }
            feedback = [
                {
                    "claim_id": None,
                    "claim_key": None,
                    "status": "missing",
                    "failed_checks": ["no_claims"],
                    "reason": "investigator produced no claim drafts",
                }
            ]
            persist_node(
                conn,
                run,
                status="completed",
                output={
                    "claims": 0,
                    "supported": 0,
                    "reinvestigate": True,
                    "feedback": feedback,
                },
            )
            return {
                "claims": [],
                "phase": "needs_evidence",
                "verification_feedback": feedback,
                "reinvestigate_rounds": rounds + 1,
                "budget": budget.to_state(),
                "step": step + 1,
            }
        persist_node(
            conn,
            run,
            status="completed",
            output={"claims": 0, "stop_reason": "no_claims"},
            audit_status="stopped",
        )
        return {
            "claims": [],
            "phase": "verified",
            "stop_reason": "no_claims",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    case = case_row(conn, case_id)
    try:
        transition_case(
            conn,
            case_id,
            from_statuses=("investigating", "verifying"),
            to_status="verifying",
            trace_id=trace_id,
            actor=actor,
            expected_version=int(case["state_version"]),
            reason="verifier",
        )
    except CaseTransitionConflict as exc:
        persist_node(conn, run, status="failed", error=exc)
        return {
            "stop_reason": "verifier_failed",
            "error": str(exc)[:500],
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    results: list[dict[str, Any]] = []
    try:
        conn.execute("BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc)
        for draft in claim_drafts:
            evidence_ids = list(
                dict.fromkeys(
                    str(item) for item in draft.get("evidence_ids", [])
                )
            )
            _validate_evidence(conn, case_id, evidence_ids)
            try:
                window, clamped = _clamp_window(
                    conn, case_id, draft.get("time_window"), now
                )
            except VerifierError as exc:
                results.append(
                    {
                        "claim_id": None,
                        "claim_key": str(draft.get("claim_key", "")),
                        "status": "invalid",
                        "reason": str(exc),
                        "checks": [],
                    }
                )
                continue
            claim_id = _claim_id(case_id, str(draft["claim_key"]))
            existing = conn.execute(
                "SELECT claim_id FROM claims WHERE claim_id = ?", (claim_id,)
            ).fetchone()
            if existing is None:
                spec = {
                    "claim_key": str(draft["claim_key"]),
                    "claim_type": str(draft["claim_type"]),
                    "text": str(draft["text"]),
                    "confidence": float(draft.get("confidence", 0.5)),
                    "entities": list(draft.get("entities", [])),
                    "links": [
                        {"evidence_ref": item, "relation": "supports"}
                        for item in evidence_ids
                    ],
                    "time_window": window,
                    "created_by": "agent:investigator",
                }
                evidence_mod.add_claim(
                    conn,
                    case_id,
                    spec,
                    {item: item for item in evidence_ids},
                    trace_id,
                )
            verified = cev.verify_claim(conn, claim_id, trace_id)
            verified["claim_key"] = str(draft.get("claim_key", ""))
            verified["window_clamped"] = clamped
            verified.update(_claim_snapshot(conn, claim_id))
            results.append(verified)
        evidence_mod.update_case_snapshot(conn, case_id, trace_id)
        conn.execute("COMMIT")
    except Exception as exc:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        persist_node(conn, run, status="failed", error=exc)
        return {
            "stop_reason": "verifier_failed",
            "error": str(exc)[:500],
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    supported = sum(1 for item in results if item.get("status") == "supported")
    if supported == 0 and rounds < max_rounds:
        failure = _transition_back_to_investigating(
            conn, case_id, trace_id, actor
        )
        if failure is not None:
            persist_node(conn, run, status="failed", error=VerifierError(failure))
            return {
                "stop_reason": "verifier_failed",
                "error": failure[:500],
                "phase": "stopped",
                "budget": budget.to_state(),
                "step": step + 1,
            }
        feedback = _feedback(results)
        persist_node(
            conn,
            run,
            status="completed",
            output={
                "claims": len(results),
                "supported": 0,
                "reinvestigate": True,
                "feedback": feedback,
            },
        )
        return {
            "claims": results,
            "phase": "needs_evidence",
            "verification_feedback": feedback,
            "reinvestigate_rounds": rounds + 1,
            "budget": budget.to_state(),
            "step": step + 1,
        }

    persist_node(
        conn,
        run,
        status="completed",
        output={
            "claims": len(results),
            "supported": supported,
            "statuses": [item.get("status") for item in results],
        },
    )
    return {
        "claims": results,
        "phase": "verified",
        "verification_feedback": [],
        "reinvestigate_rounds": rounds,
        "budget": budget.to_state(),
        "step": step + 1,
    }
