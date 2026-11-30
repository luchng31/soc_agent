"""OPA policy client for risk-tiered response / target-stack action authorization.

The Python RTA mirror remains the deterministic fallback used by the bare
slice.  The target stack calls OPA as an additional, restrictive gate at ``propose`` and
``execute`` time: if OPA is enabled and unavailable, L1/L2 operations fail
closed; if OPA denies, the action is persisted/blocked or rejected.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Mapping

from ..config import Settings


class OpaUnavailable(RuntimeError):
    """OPA is enabled but the policy endpoint could not be evaluated."""


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    return {}


def _json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return {}
        return _mapping(parsed)
    return _mapping(value)


def _target(value: Any) -> dict[str, Any]:
    target = _json_object(value)
    return {
        "type": str(target.get("type") or ""),
        "value": str(target.get("value") or ""),
        "protected": bool(target.get("protected", False)),
        "in_scope": bool(target.get("in_scope", True)),
    }


def _claim_payload(claim: Any) -> dict[str, Any]:
    row = _mapping(claim)
    confidence = row.get("confidence", 0.0)
    try:
        confidence = float(confidence)
    except (TypeError, ValueError):
        confidence = 0.0
    return {
        "claim_id": str(row.get("claim_id") or ""),
        "status": str(row.get("status") or ""),
        "confidence": confidence,
        "verified_at": str(row.get("verified_at") or ""),
        "claim_type": str(row.get("claim_type") or ""),
    }


def _case_payload(case: Any) -> dict[str, Any]:
    row = _mapping(case)
    return {
        "case_id": str(row.get("id") or row.get("case_id") or ""),
        "status": str(row.get("status") or ""),
        "evidence_snapshot_hash": str(row.get("evidence_snapshot_hash") or ""),
    }


def _action_payload(action: Any) -> dict[str, Any]:
    row = _mapping(action)
    return {
        "action_id": str(row.get("action_id") or ""),
        "case_id": str(row.get("case_id") or ""),
        "claim_id": str(row.get("claim_id") or ""),
        "action_type": str(row.get("action_type") or ""),
        "risk_tier": str(row.get("risk_tier") or ""),
        "target": _target(row.get("target")),
        "rollback_plan": row.get("rollback_plan"),
        "evidence_snapshot_hash": str(row.get("evidence_snapshot_hash") or ""),
        "idempotency_key": str(row.get("idempotency_key") or ""),
        "requested_by": str(row.get("requested_by") or ""),
        "status": str(row.get("status") or ""),
    }


def _approval_payload(approval: Any) -> dict[str, Any] | None:
    if approval is None:
        return None
    row = _mapping(approval)
    status = row.get("status") or row.get("decision")
    return {
        "status": str(status or ""),
        "approver": str(row.get("approver") or ""),
        "evidence_snapshot_hash": str(row.get("evidence_snapshot_hash") or ""),
        "expires_at": str(row.get("expires_at") or ""),
    }


def build_input(
    operation: str,
    action: Any,
    claim: Any,
    case: Any,
    approval: Any = None,
) -> dict[str, Any]:
    return {
        "operation": operation,
        "action": _action_payload(action),
        "claim": _claim_payload(claim),
        "case": _case_payload(case),
        "approval": _approval_payload(approval),
    }


def decision_url(settings: Settings) -> str:
    path = settings.opa_decision_path.strip("/").replace(".", "/")
    return f"{settings.opa_url.rstrip('/')}/v1/data/{path}"


def decide(
    settings: Settings,
    operation: str,
    action: Any,
    claim: Any,
    case: Any,
    approval: Any = None,
) -> dict[str, Any] | None:
    """Return ``{"allow": bool, "reason": str}`` or ``None`` when disabled.

    Raises :class:`OpaUnavailable` when OPA is enabled but the request fails,
    so callers can apply the documented fail-closed rule.
    """

    if not settings.opa_enabled:
        return None
    payload = {"input": build_input(operation, action, claim, case, approval)}
    request = urllib.request.Request(
        decision_url(settings),
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=settings.opa_timeout) as response:
            body = response.read().decode("utf-8")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise OpaUnavailable(str(exc)) from exc
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise OpaUnavailable("OPA returned invalid JSON") from exc
    result = parsed.get("result")
    if not isinstance(result, dict) or "allow" not in result:
        raise OpaUnavailable("OPA decision is missing allow")
    return {
        "allow": bool(result.get("allow")),
        "reason": str(result.get("reason") or "opa_decision"),
        "engine": "opa",
    }


def health(settings: Settings) -> dict[str, Any]:
    if not settings.opa_enabled:
        return {"status": "disabled"}
    url = f"{settings.opa_url.rstrip('/')}/health"
    try:
        with urllib.request.urlopen(url, timeout=settings.opa_timeout) as response:
            ok = 200 <= response.status < 300
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"status": "error", "error": str(exc)}
    return {"status": "ok" if ok else "error"}
