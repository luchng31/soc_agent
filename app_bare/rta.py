"""Risk-Tiered Authorization (RTA) v0.

This is the dependency-free Python mirror of ``policies/action_authz.rego``.
It is intentionally deterministic: an LLM or prompt cannot decide whether an
action is allowed.

The evaluator is used at two points:

* ``operation="propose"``: determine whether the action may be recorded and
  whether it is auto-approved or must wait for a human.
* ``operation="execute"``: re-check the action, evidence snapshot and approval
  immediately before the (simulated) executor runs.

L1 ``propose`` additionally requires at least
``SOC_L1_MIN_PLATFORM_GROUPS`` (default 2) distinct source groups among the
claim's supporting evidence, so a single corroborating platform source cannot
drive a firewall-class action by itself.  L2 auto-containment uses the same
independence idea via ``SOC_L2_MIN_PLATFORM_GROUPS`` (default 2); confidence is
never an authorization input.  The caller assembles the claim's
``platform_source_groups`` (see ``app_bare.actions``).
"""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from .evidence import parse_iso

READ_ONLY_ACTIONS = frozenset(
    {
        "collect_artifact",
        "enrich",
        "query_graph",
        "read_alert",
        "read_asset",
        "read_identity",
        "read_intel",
    }
)
REVERSIBLE_ACTIONS = frozenset(
    {"block_ip", "quarantine_file", "open_ticket", "notify"}
)
CONTROLLED_ACTIONS = frozenset({"isolate_host", "disable_user"})
PROTECTED_TARGET_VALUES = frozenset(
    {
        "dc-01",
        "dns-01",
        "backup-01",
        "log-01",
        "jump-01",
        "prod-db-01",
        "kms-01",
        "core-switch-01",
    }
)
APPROVAL_TTL_MINUTES = 30
L2_MIN_PLATFORM_GROUPS_DEFAULT = 2

IN_SCOPE_TARGET_TYPES = frozenset({"ip", "host", "file", "user", "other"})


def resolve_target(target: Any) -> dict[str, Any]:
    """Normalize the target and enforce scope server-side.

    Scope is a server decision: the target type must be one the response
    scope covers, and the caller cannot widen it by passing ``in_scope``.
    The pilot additionally enforces a protected-name list; a production
    resolver would replace both checks with the asset inventory.
    """
    raw = _as_mapping(target)
    entity_type = str(raw.get("type", "")).strip()
    value = str(raw.get("value", "")).strip()
    if not entity_type or not value:
        raise ValueError("target.type and target.value are required")
    protected = bool(raw.get("protected", False)) or (
        value.lower() in PROTECTED_TARGET_VALUES
    )
    in_scope = entity_type.lower() in IN_SCOPE_TARGET_TYPES
    return {
        "type": entity_type,
        "value": value,
        "protected": protected,
        "in_scope": in_scope,
    }


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    try:
        return value[name]
    except (KeyError, TypeError):
        return default


def _as_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    return {}


def approval_expiry(now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("approval_expiry requires a timezone-aware datetime")
    return (now + timedelta(minutes=APPROVAL_TTL_MINUTES)).isoformat()


def _allow(reason: str) -> dict[str, Any]:
    return {"allow": True, "reason": reason}


def _deny(reason: str) -> dict[str, Any]:
    return {"allow": False, "reason": reason}


def _snapshot_ok(action: Mapping[str, Any], case: Mapping[str, Any]) -> bool:
    action_hash = _field(action, "evidence_snapshot_hash")
    case_hash = _field(case, "evidence_snapshot_hash")
    return bool(action_hash) and action_hash == case_hash


def _min_platform_groups() -> int:
    """L1 gate floor; default 2, invalid values fall back to 2 (fail-closed-ish)."""
    raw = os.environ.get("SOC_L1_MIN_PLATFORM_GROUPS", "")
    if not raw.strip():
        return 2
    try:
        value = int(raw)
    except ValueError:
        return 2
    return max(0, value)


def _min_l2_platform_groups() -> int:
    """L2 auto-containment evidence floor; invalid values fall back to 2."""
    raw = os.environ.get("SOC_L2_MIN_PLATFORM_GROUPS", "")
    if not raw.strip():
        return L2_MIN_PLATFORM_GROUPS_DEFAULT
    try:
        value = int(raw)
    except ValueError:
        return L2_MIN_PLATFORM_GROUPS_DEFAULT
    return max(1, value)


def _l2_auto_eligible(claim: Mapping[str, Any]) -> bool:
    """L2 auto gate: verified claim with enough independent source groups.

    Confidence is deliberately not an authorization input.  Evidence
    completeness (supported status, rollback plan, snapshot match, scope,
    protected target) is already enforced by ``_common_action_checks``.
    """
    return bool(_field(claim, "verified_at")) and (
        len(_platform_groups(claim)) >= _min_l2_platform_groups()
    )


def _platform_groups(claim: Mapping[str, Any]) -> list[str]:
    groups = _field(claim, "platform_source_groups", [])
    if not isinstance(groups, list):
        return []
    return [str(item) for item in groups if item is not None]


def _common_action_checks(
    action: Mapping[str, Any],
    claim: Mapping[str, Any],
    case: Mapping[str, Any],
) -> str | None:
    target = _as_mapping(_field(action, "target"))
    if not _field(claim, "status") == "supported":
        return "claim_not_supported"
    if not _field(action, "rollback_plan"):
        return "rollback_plan_required"
    if not bool(target.get("in_scope")):
        return "target_out_of_scope"
    if not _snapshot_ok(action, case):
        return "evidence_snapshot_mismatch"
    if not _field(action, "idempotency_key"):
        return "missing_idempotency_key"
    return None


def _authorize_l0(
    operation: str,
    action: Mapping[str, Any],
) -> dict[str, Any]:
    if _field(action, "action_type") not in READ_ONLY_ACTIONS:
        return _deny("l0_action_type_not_allowed")
    if operation == "propose":
        return _allow("l0_read_only")
    if operation == "execute" and _field(action, "status") == "approved":
        return _allow("l0_read_only")
    return _deny("action_status_not_approved")


def _authorize_l1(
    operation: str,
    action: Mapping[str, Any],
    claim: Mapping[str, Any],
    case: Mapping[str, Any],
) -> dict[str, Any]:
    if _field(action, "action_type") not in REVERSIBLE_ACTIONS:
        return _deny("l1_action_type_not_allowed")
    failure = _common_action_checks(action, claim, case)
    if failure:
        return _deny(failure)
    if operation == "propose":
        if len(_platform_groups(claim)) < _min_platform_groups():
            return _deny("l1_platform_groups_insufficient")
        return _allow("l1_reversible")
    if operation == "execute" and _field(action, "status") == "approved":
        return _allow("l1_reversible")
    return _deny("action_status_not_approved")


def _check_approval(
    action: Mapping[str, Any],
    approval: Mapping[str, Any] | None,
    now: datetime,
) -> str | None:
    if approval is None:
        return "approval_required"
    if _field(approval, "status") != "approved":
        return "approval_not_approved"
    if _field(approval, "approver") == _field(action, "requested_by"):
        return "approver_is_requester"
    if _field(approval, "evidence_snapshot_hash") != _field(
        action, "evidence_snapshot_hash"
    ):
        return "approval_snapshot_mismatch"
    expires_at = _field(approval, "expires_at")
    if not expires_at:
        return "approval_expired"
    try:
        if now >= parse_iso(str(expires_at)):
            return "approval_expired"
    except ValueError:
        return "approval_expired"
    return None


def _authorize_l2(
    operation: str,
    action: Mapping[str, Any],
    claim: Mapping[str, Any],
    case: Mapping[str, Any],
    approval: Mapping[str, Any] | None,
    now: datetime,
) -> dict[str, Any]:
    if _field(action, "action_type") not in CONTROLLED_ACTIONS:
        return _deny("l2_action_type_not_allowed")
    failure = _common_action_checks(action, claim, case)
    if failure:
        return _deny(failure)
    if operation == "propose":
        if _field(action, "status") != "proposed":
            return _deny("action_status_not_proposed")
        if str(_field(action, "requested_by", "")).startswith("agent:"):
            # Machine-initiated containment never auto-approves; the human
            # approver vs machine requester separation must hold end to end.
            return _allow("l2_pending_approval")
        if _l2_auto_eligible(claim):
            return _allow("l2_auto_evidence_groups")
        return _allow("l2_pending_approval")
    if operation == "execute":
        if _field(action, "status") != "approved":
            return _deny("action_status_not_approved")
        approval_failure = _check_approval(action, approval, now)
        if approval_failure:
            return _deny(approval_failure)
        if str(_field(approval, "approver", "")).startswith("policy:"):
            return _allow("l2_policy_auto_approved")
        return _allow("l2_human_approved")
    return _deny("invalid_operation")


def authorize(
    operation: str,
    action: Mapping[str, Any],
    claim: Mapping[str, Any],
    case: Mapping[str, Any],
    approval: Mapping[str, Any] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Authorize one propose/execute operation.

    The returned object is the policy decision only. Persistence and audit are
    handled by ``app_bare.actions``.
    """
    if operation not in {"propose", "execute"}:
        return _deny("invalid_operation")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("authorize requires a timezone-aware now")

    risk_tier = _field(action, "risk_tier")
    target = _as_mapping(_field(action, "target"))

    # L3 is denied before every other check. There is no allow path.
    if risk_tier == "L3":
        return _deny("l3_never_allowed")
    if risk_tier in {"L1", "L2"} and bool(target.get("protected")):
        return _deny("protected_target")
    if risk_tier == "L0":
        return _authorize_l0(operation, action)
    if risk_tier == "L1":
        return _authorize_l1(operation, action, claim, case)
    if risk_tier == "L2":
        return _authorize_l2(operation, action, claim, case, approval, now)
    return _deny("unknown_risk_tier")
