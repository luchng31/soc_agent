"""Responder node: choose a supported claim and propose a bounded action."""

from __future__ import annotations

from typing import Any

from ...config import Settings
from ..budget import Budget, BudgetExceeded, estimate_tokens
from ..llm import LlmClient
from ..runtime import (
    CaseTransitionConflict,
    persist_node,
    start_node,
    transition_case,
)
from ..state import ResponderOutput
from ..tools import ToolError, ToolGateway
from .common import compact_claims, system_prompt, untrusted, usage_tokens

RESPONDER_AGENT = "responder"
RESPONDER_NODE = "responder"
RESPONDER_PROMPT_VERSION = "responder-v2"

_ACTION_CATALOG = {
    "actions": [
        {"action_type": "block_ip", "risk_tier": "L1", "target_type": "ip"},
        {"action_type": "quarantine_file", "risk_tier": "L1", "target_type": "file"},
        {"action_type": "open_ticket", "risk_tier": "L0", "target_type": "other"},
        {"action_type": "notify", "risk_tier": "L0", "target_type": "other"},
        {"action_type": "isolate_host", "risk_tier": "L2", "target_type": "host"},
        {"action_type": "disable_user", "risk_tier": "L2", "target_type": "user"},
    ],
    "forbidden": ["L3", "execute"],
}


def _finish(
    conn: Any,
    run: Any,
    *,
    phase: str,
    stop_reason: str | None,
    action: dict[str, Any] | None,
    output: dict[str, Any],
    budget: Budget,
    step: int,
    usages: list[Any],
) -> dict[str, Any]:
    persist_node(conn, run, status="completed", output=output, usages=usages)
    return {
        "action": action,
        "phase": phase,
        "stop_reason": stop_reason,
        "budget": budget.to_state(),
        "step": step + 1,
    }


def run_responder(
    conn: Any,
    settings: Settings,
    llm: LlmClient,
    gateway: ToolGateway,
    state: dict[str, Any],
) -> dict[str, Any]:
    case_id = str(state["case_id"])
    trace_id = str(state["trace_id"])
    actor = str(state["actor"])
    step = int(state.get("step", 1))
    budget = Budget.from_state(state.get("budget"))
    claims = list(state.get("claims", []))
    supported = [item for item in claims if item.get("status") == "supported"]
    run = start_node(
        conn,
        case_id=case_id,
        trace_id=trace_id,
        actor=actor,
        node=RESPONDER_NODE,
        agent=RESPONDER_AGENT,
        step=step,
        model=settings.llm_model,
        prompt_version=RESPONDER_PROMPT_VERSION,
    )

    gateway.allow(["propose_action"])

    if not supported:
        try:
            transition_case(
                conn,
                case_id,
                from_statuses=("verifying", "investigating"),
                to_status="needs_human",
                trace_id=trace_id,
                actor=actor,
                reason="no_supported_claim",
            )
        except CaseTransitionConflict as exc:
            persist_node(conn, run, status="failed", error=exc)
            return {
                "stop_reason": "responder_failed",
                "error": str(exc)[:500],
                "phase": "stopped",
                "budget": budget.to_state(),
                "step": step + 1,
            }
        return _finish(
            conn,
            run,
            phase="needs_human",
            stop_reason="no_supported_claim",
            action=None,
            output={"action": "none", "reason": "no_supported_claim"},
            budget=budget,
            step=step,
            usages=[],
        )

    try:
        budget.check()
    except BudgetExceeded as exc:
        persist_node(
            conn, run, status="failed", error=exc, audit_status="stopped"
        )
        return {
            "stop_reason": f"budget:{exc.reason}",
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    payload = {
        "claims": compact_claims(claims),
        "action_catalog": _ACTION_CATALOG,
        "budget": budget.to_state(),
    }
    system = system_prompt("responder_v2.md")
    user = untrusted(payload)
    try:
        budget.check_input(estimate_tokens(system) + estimate_tokens(user))
    except BudgetExceeded as exc:
        persist_node(
            conn, run, status="failed", error=exc, audit_status="stopped"
        )
        return {
            "stop_reason": f"budget:{exc.reason}",
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }
    try:
        result = llm.complete_json(
            system_prompt=system,
            user_prompt=user,
            schema=ResponderOutput,
            agent=RESPONDER_AGENT,
        )
    except Exception as exc:
        persist_node(
            conn,
            run,
            status="failed",
            error=exc,
            usages=list(getattr(exc, "usages", []) or []),
        )
        return {
            "stop_reason": "responder_failed",
            "error": str(exc)[:500],
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    usages = result.usages
    try:
        budget.add_tokens(usage_tokens(usages))
    except BudgetExceeded as exc:
        persist_node(
            conn, run, status="failed", error=exc, usages=usages, audit_status="stopped"
        )
        return {
            "stop_reason": f"budget:{exc.reason}",
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    output = result.output
    if output.action == "none":
        try:
            transition_case(
                conn,
                case_id,
                from_statuses=("verifying", "investigating"),
                to_status="needs_human",
                trace_id=trace_id,
                actor=actor,
                reason="responder_no_action",
            )
        except CaseTransitionConflict as exc:
            persist_node(conn, run, status="failed", error=exc, usages=usages)
            return {
                "stop_reason": "responder_failed",
                "error": str(exc)[:500],
                "phase": "stopped",
                "budget": budget.to_state(),
                "step": step + 1,
            }
        return _finish(
            conn,
            run,
            phase="needs_human",
            stop_reason="responder_no_action",
            action=None,
            output={"action": "none", "rationale": output.rationale},
            budget=budget,
            step=step,
            usages=usages,
        )

    supported_ids = {str(item["claim_id"]) for item in supported}
    if output.claim_id not in supported_ids:
        exc = ValueError("claim_id is not a supported claim in this case")
        persist_node(conn, run, status="failed", error=exc, usages=usages)
        return {
            "stop_reason": "responder_invalid_claim",
            "error": str(exc),
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }
    if not output.action_type or not output.risk_tier or output.target is None:
        exc = ValueError("propose requires action_type, risk_tier and target")
        persist_node(conn, run, status="failed", error=exc, usages=usages)
        return {
            "stop_reason": "responder_invalid_action",
            "error": str(exc),
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    try:
        action = gateway.call(
            "propose_action",
            {
                "claim_id": output.claim_id,
                "action_type": output.action_type,
                "risk_tier": output.risk_tier,
                "target": {
                    "type": output.target.type,
                    "value": output.target.value,
                },
                "params": output.params,
                "rollback_plan": output.rollback_plan,
            },
        )
    except ToolError as exc:
        budget.tool_calls = gateway.budget.tool_calls
        persist_node(
            conn, run, status="failed", error=exc, usages=usages, audit_status="stopped"
        )
        try:
            transition_case(
                conn,
                case_id,
                from_statuses=("verifying", "investigating"),
                to_status="needs_human",
                trace_id=trace_id,
                actor=actor,
                reason=f"action_tool_error:{type(exc).__name__}",
            )
        except CaseTransitionConflict:
            pass
        return {
            "stop_reason": f"action_tool_error:{type(exc).__name__}",
            "error": str(exc)[:500],
            "phase": "needs_human",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    budget.tool_calls = gateway.budget.tool_calls
    try:
        budget.add_step()
    except BudgetExceeded as exc:
        persist_node(
            conn, run, status="failed", error=exc, usages=usages, audit_status="stopped"
        )
        return {
            "stop_reason": f"budget:{exc.reason}",
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    status = str(action.get("status", ""))
    if status in {"pending_approval", "approved"}:
        to_status = "awaiting_approval"
        stop_reason = None
    else:
        to_status = "needs_human"
        stop_reason = f"action_{status}"
    try:
        transition_case(
            conn,
            case_id,
            from_statuses=("verifying", "investigating"),
            to_status=to_status,
            trace_id=trace_id,
            actor=actor,
            reason=f"action:{status}",
        )
    except CaseTransitionConflict as exc:
        persist_node(conn, run, status="failed", error=exc, usages=usages)
        return {
            "stop_reason": "responder_failed",
            "error": str(exc)[:500],
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    return _finish(
        conn,
        run,
        phase=to_status,
        stop_reason=stop_reason,
        action=action,
        output={
            "action_id": action.get("action_id"),
            "action_type": action.get("action_type"),
            "action_status": status,
            "stop_reason": stop_reason,
        },
        budget=budget,
        step=step,
        usages=usages,
    )
