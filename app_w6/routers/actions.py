"""Action proposal, approval, execution and rollback routes."""

from __future__ import annotations

import logging
import sqlite3
from typing import Any, NoReturn

from fastapi import APIRouter, Depends, Request

from app_bare import actions
from app_bare import api_views
from app_bare import firewall
from app_bare import fp_registry
from app_bare import rta
from app_bare import server as core

from ..auth import (
    Identity,
    require_analyst,
    require_approver,
    require_executor,
    require_read,
)
from ..config import Settings
from ..deps import (
    get_db,
    get_services,
    get_settings,
    idempotency_key as idempotency_key_dependency,
    trace_id as trace_id_dependency,
)
from ..errors import ApiError
from ..jobs import sync_case_safe
from ..schemas import (
    ActionApproveIn,
    ActionExecuteIn,
    ActionProposeIn,
    ActionRollbackIn,
)
from ..services import Services
from ..services import opa
from ..services.opa import OpaUnavailable

logger = logging.getLogger("soc_agent.w6.actions")
router = APIRouter(tags=["actions"])


def _parse_uuid(value: str, field: str) -> str:
    try:
        return core.parse_uuid(value, field)
    except core.ValidationError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


def _raise_action_error(exc: Exception) -> NoReturn:
    if isinstance(exc, actions.ActionNotFound):
        raise ApiError(404, "NOT_FOUND", str(exc)) from exc
    if isinstance(exc, actions.CaseClosed):
        raise ApiError(409, "CONFLICT", "case is closed") from exc
    if isinstance(exc, actions.IdempotencyConflict):
        raise ApiError(409, "IDEMPOTENCY_CONFLICT", str(exc)) from exc
    if isinstance(exc, actions.InvalidTransition):
        raise ApiError(409, "CONFLICT", str(exc)) from exc
    if isinstance(exc, actions.PolicyDenied):
        raise ApiError(
            403, "POLICY_DENIED", exc.reason, {"reason": exc.reason}
        ) from exc
    if isinstance(exc, sqlite3.IntegrityError):
        raise ApiError(409, "CONFLICT", "database constraint conflict") from exc
    if isinstance(exc, ValueError):
        raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc
    raise exc


def _case_claim(conn: Any, case_id: str, claim_id: str) -> tuple[Any, Any]:
    case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        raise ApiError(404, "NOT_FOUND", "case not found")
    claim = conn.execute(
        "SELECT * FROM claims WHERE claim_id = ? AND case_id = ?",
        (claim_id, case_id),
    ).fetchone()
    if claim is None:
        raise ApiError(404, "NOT_FOUND", "claim not found")
    return case, claim


def _action_context(
    conn: Any, action_id: str
) -> tuple[dict[str, Any], Any, Any]:
    item = actions.get_action(conn, action_id)
    if item is None:
        raise ApiError(404, "NOT_FOUND", "action not found")
    case = conn.execute(
        "SELECT * FROM cases WHERE id = ?", (item["case_id"],)
    ).fetchone()
    claim = conn.execute(
        "SELECT * FROM claims WHERE claim_id = ?", (item["claim_id"],)
    ).fetchone()
    if case is None or claim is None:
        raise ApiError(404, "NOT_FOUND", "case or claim not found")
    return item, case, claim


def _opa_guard(
    settings: Settings,
    operation: str,
    action: Any,
    claim: Any,
    case: Any,
    approval: Any,
    risk_tier: str,
) -> dict[str, Any] | None:
    if not settings.opa_enabled:
        return None
    try:
        return opa.decide(settings, operation, action, claim, case, approval)
    except OpaUnavailable as exc:
        if risk_tier in {"L1", "L2"}:
            raise ApiError(
                503,
                "POLICY_UNAVAILABLE",
                "OPA policy engine is unavailable",
                {"error": str(exc)},
            ) from exc
        logger.warning("OPA unavailable for %s action: %s", risk_tier, exc)
        return None


@router.post("/v1/cases/{case_id}/actions", status_code=201)
def propose_action(
    case_id: str,
    payload: ActionProposeIn,
    request: Request,
    identity: Identity = Depends(require_analyst),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    claim_id = _parse_uuid(payload.claim_id, "claim_id")
    key = idempotency_key_dependency(
        request, body_value=payload.idempotency_key
    )
    case, claim = _case_claim(conn, case_id, claim_id)
    try:
        target = rta.resolve_target(payload.target.model_dump())
    except ValueError as exc:
        raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc

    spec = {
        "claim_id": claim_id,
        "action_type": payload.action_type,
        "risk_tier": payload.risk_tier,
        "target": target,
        "params": payload.params,
        "rollback_plan": payload.rollback_plan,
        "requested_by": identity.actor_id,
        "idempotency_key": key,
    }
    action_for_policy = {
        **spec,
        "action_id": "",
        "case_id": case_id,
        "status": "proposed",
        "evidence_snapshot_hash": case["evidence_snapshot_hash"],
    }
    policy_decision = _opa_guard(
        settings,
        "propose",
        action_for_policy,
        claim,
        case,
        None,
        payload.risk_tier,
    )
    try:
        item = actions.propose_action(
            conn,
            case_id,
            spec,
            trace_id,
            policy_decision=policy_decision,
            auto_execute=not settings.opa_enabled,
        )
        policy = item.get("policy") or {}
        if (
            settings.opa_enabled
            and item.get("status") == "approved"
            and item.get("risk_tier") == "L2"
            and policy.get("reason") == "l2_auto_evidence_groups"
        ):
            execute_policy = _opa_guard(
                settings,
                "execute",
                item,
                claim,
                case,
                item.get("approval"),
                "L2",
            )
            item = actions.execute_action(
                conn,
                item["action_id"],
                actor=identity.actor_id,
                trace_id=trace_id,
                policy_decision=execute_policy,
            )
    except (
        actions.ActionError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    sync_case_safe(services, conn, case_id)
    return api_views.action_public(item)


@router.get("/v1/actions/{action_id}")
def get_action(
    action_id: str,
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    item = actions.get_action(conn, action_id)
    if item is None:
        raise ApiError(404, "NOT_FOUND", "action not found")
    return api_views.action_public(item)


@router.post("/v1/actions/{action_id}/approve")
def approve_action(
    action_id: str,
    payload: ActionApproveIn,
    identity: Identity = Depends(require_approver),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    fp_verdict_id: str | None = None
    try:
        item = actions.approve_action(
            conn,
            action_id,
            approver=identity.actor_id,
            decision=payload.decision,
            evidence_snapshot_hash=payload.evidence_snapshot_hash,
            reason=payload.reason,
            trace_id=trace_id,
        )
        if payload.decision == "rejected" and payload.false_positive_registration:
            approval = item.get("approval") or {}
            result = fp_registry.register_false_positive(
                conn,
                case_id=item["case_id"],
                action_id=action_id,
                approval_id=approval["approval_id"],
                approver=identity.actor_id,
                reason=payload.reason,
                ttl_seconds=payload.false_positive_registration.ttl_seconds,
                decided_at=approval.get("decided_at"),
                trace_id=trace_id,
            )
            fp_verdict_id = result["verdict_id"]
            item = actions.get_action(conn, action_id) or item
    except (
        actions.ActionError,
        fp_registry.FPRegistryError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    sync_case_safe(services, conn, item["case_id"])
    public = api_views.action_public(item)
    if fp_verdict_id is not None:
        public["false_positive_verdict_id"] = fp_verdict_id
    return public


@router.post("/v1/actions/{action_id}/execute")
def execute_action(
    action_id: str,
    payload: ActionExecuteIn,
    identity: Identity = Depends(require_executor),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    item, case, claim = _action_context(conn, action_id)
    policy_decision = _opa_guard(
        settings,
        "execute",
        item,
        claim,
        case,
        item.get("approval"),
        str(item["risk_tier"]),
    )
    try:
        item = actions.execute_action(
            conn,
            action_id,
            actor=identity.actor_id,
            trace_id=trace_id,
            dry_run=payload.dry_run,
            policy_decision=policy_decision,
        )
        if item.get("action_type") == "block_ip" and not item.get("dry_run_only"):
            result = firewall.actuate_block(
                action_id=item["action_id"],
                target=item.get("target"),
                case_id=item["case_id"],
                trace_id=trace_id,
            )
            result_payload = firewall.result_payload(result)
            if result.get("ok"):
                core.append_audit(
                    conn,
                    item["case_id"],
                    trace_id,
                    identity.actor_id,
                    "action.actuated",
                    result_payload,
                )
            else:
                error_text = str(
                    result.get("error") or "firewall_actuation_failed"
                )[:2000]
                conn.execute(
                    "UPDATE actions SET status = 'failed', updated_at = ?, "
                    " error = ? WHERE action_id = ?",
                    (core.now_iso(), error_text, item["action_id"]),
                )
                core.append_audit(
                    conn,
                    item["case_id"],
                    trace_id,
                    identity.actor_id,
                    "action.actuated_failed",
                    result_payload,
                )
                refreshed = actions.get_action(conn, item["action_id"])
                if refreshed is not None:
                    item = refreshed
    except (
        actions.ActionError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    sync_case_safe(services, conn, item["case_id"])
    return api_views.action_public(item)


@router.post("/v1/actions/{action_id}/rollback")
def rollback_action(
    action_id: str,
    payload: ActionRollbackIn,
    request: Request,
    identity: Identity = Depends(require_executor),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    action_id = _parse_uuid(action_id, "action_id")
    key = idempotency_key_dependency(
        request, body_value=payload.idempotency_key
    )
    try:
        item = actions.rollback_action(
            conn,
            action_id,
            actor=identity.actor_id,
            reason=payload.reason,
            idempotency_key=key,
            trace_id=trace_id,
        )
        if item.get("action_type") == "block_ip" and not item.get("deduplicated"):
            result = firewall.actuate_unblock(
                action_id=item["action_id"],
                target=item.get("target"),
                case_id=item["case_id"],
                trace_id=trace_id,
            )
            result_payload = firewall.result_payload(result)
            if result.get("ok"):
                result_payload["note"] = "unblock"
                core.append_audit(
                    conn,
                    item["case_id"],
                    trace_id,
                    identity.actor_id,
                    "action.actuated",
                    result_payload,
                )
            else:
                core.append_audit(
                    conn,
                    item["case_id"],
                    trace_id,
                    identity.actor_id,
                    "action.unblocked_failed",
                    result_payload,
                )
    except (
        actions.ActionError,
        sqlite3.IntegrityError,
        ValueError,
    ) as exc:
        _raise_action_error(exc)
    sync_case_safe(services, conn, item["case_id"])
    return api_views.action_public(item)
