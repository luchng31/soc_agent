"""Investigator node: bounded tool-calling loop that drafts claims."""

from __future__ import annotations

import hashlib
from typing import Any

from app_bare import server as core

from ...config import Settings
from ..budget import Budget, BudgetExceeded, estimate_tokens
from ..llm import LlmClient
from ..runtime import persist_node, start_node
from ..state import InvestigatorDecision
from ..tools import ToolError, ToolGateway, tool_catalog
from .common import (
    compact_tool_result,
    system_prompt,
    untrusted,
    usage_tokens,
)

INVESTIGATOR_AGENT = "investigator"
INVESTIGATOR_NODE = "investigator"
INVESTIGATOR_PROMPT_VERSION = "investigator-v2"


def _call_key(tool: str, arguments: dict[str, Any]) -> str:
    payload = core.canonical_json({"tool": tool, "arguments": arguments})
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _evidence_ids(result: Any) -> set[str]:
    ids: set[str] = set()
    if not isinstance(result, dict):
        return ids
    for item in result.get("evidence", []) or []:
        if isinstance(item, dict) and item.get("evidence_id"):
            ids.add(str(item["evidence_id"]))
    return ids


def _prior_evidence_ids(results: list[dict[str, Any]]) -> set[str]:
    ids: set[str] = set()
    for item in results:
        ids.update(_evidence_ids(item.get("result")))
    return ids


def _stop(
    conn: Any,
    run: Any,
    reason: str,
    exc: Exception | None,
    usages: list[Any],
    budget: Budget,
    step: int,
) -> dict[str, Any]:
    persist_node(
        conn,
        run,
        status="completed",
        output={"stop_reason": reason, "error": str(exc)[:500] if exc else None},
        usages=usages,
        audit_status="stopped",
    )
    return {
        "stop_reason": reason,
        "error": str(exc)[:500] if exc else None,
        "phase": "stopped",
        "budget": budget.to_state(),
        "step": step + 1,
    }


def run_investigator_step(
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
    investigation_steps = int(state.get("investigation_steps", 0))
    plan_max = int((state.get("plan") or {}).get("max_steps", 99))
    if investigation_steps >= plan_max:
        return {
            "stop_reason": "plan_steps_exhausted",
            "phase": "stopped",
            "step": step,
            "investigation_steps": investigation_steps,
        }
    budget = Budget.from_state(state.get("budget"))
    try:
        budget.check()
    except BudgetExceeded as exc:
        return {
            "stop_reason": f"budget:{exc.reason}",
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step,
            "investigation_steps": investigation_steps,
        }

    run = start_node(
        conn,
        case_id=case_id,
        trace_id=trace_id,
        actor=actor,
        node=INVESTIGATOR_NODE,
        agent=INVESTIGATOR_AGENT,
        step=step,
        model=settings.llm_model,
        prompt_version=INVESTIGATOR_PROMPT_VERSION,
    )
    payload = {
        "plan": state.get("plan"),
        "tool_results": [
            compact_tool_result(item)
            for item in list(state.get("tool_results", []))[-4:]
        ],
        "tools": tool_catalog(),
        "budget": budget.to_state(),
        "verification_feedback": list(state.get("verification_feedback") or []),
    }
    system = system_prompt("investigator_v2.md")
    user = untrusted(payload)
    try:
        budget.check_input(estimate_tokens(system) + estimate_tokens(user))
    except BudgetExceeded as exc:
        return _stop(conn, run, f"budget:{exc.reason}", exc, [], budget, step)
    try:
        result = llm.complete_json(
            system_prompt=system,
            user_prompt=user,
            schema=InvestigatorDecision,
            agent=INVESTIGATOR_AGENT,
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
            "stop_reason": "investigator_failed",
            "error": str(exc)[:500],
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    usages = result.usages
    try:
        budget.add_tokens(usage_tokens(usages))
    except BudgetExceeded as exc:
        return _stop(conn, run, f"budget:{exc.reason}", exc, usages, budget, step)

    decision = result.output
    if decision.action == "finish":
        drafts = [item.model_dump() for item in decision.claim_drafts]
        try:
            budget.add_step()
        except BudgetExceeded as exc:
            return _stop(conn, run, f"budget:{exc.reason}", exc, usages, budget, step)
        persist_node(
            conn,
            run,
            status="completed",
            output={
                "claims": len(drafts),
                "summary": decision.summary,
                "rationale": decision.rationale,
            },
            usages=usages,
        )
        return {
            "claim_drafts": drafts,
            "summary": decision.summary,
            "phase": "investigated",
            "budget": budget.to_state(),
            "step": step + 1,
            "investigation_steps": investigation_steps + 1,
        }

    if decision.tool is None:
        exc = ValueError("call_tool without tool")
        persist_node(conn, run, status="failed", error=exc, usages=usages)
        return {
            "stop_reason": "investigator_invalid_tool",
            "error": str(exc),
            "phase": "stopped",
            "budget": budget.to_state(),
            "step": step + 1,
        }

    key = _call_key(decision.tool, decision.arguments)
    seen = list(state.get("seen_calls", []))
    if key in seen:
        return _stop(
            conn, run, "duplicate_tool_call", None, usages, budget, step
        )

    prior_ids = _prior_evidence_ids(list(state.get("tool_results", [])))
    try:
        tool_result = gateway.call(str(decision.tool), decision.arguments)
    except ToolError as exc:
        budget.tool_calls = gateway.budget.tool_calls
        return _stop(
            conn,
            run,
            f"tool_error:{type(exc).__name__}",
            exc,
            usages,
            budget,
            step,
        )

    budget.tool_calls = gateway.budget.tool_calls
    try:
        budget.add_step()
    except BudgetExceeded as exc:
        return _stop(conn, run, f"budget:{exc.reason}", exc, usages, budget, step)

    new_ids = _evidence_ids(tool_result) - prior_ids
    no_new = 0 if new_ids else int(state.get("no_new_evidence", 0)) + 1
    results = [
        *list(state.get("tool_results", [])),
        {
            "tool": str(decision.tool),
            "arguments": decision.arguments,
            "result": compact_tool_result(tool_result),
        },
    ]
    seen.append(key)
    persist_node(
        conn,
        run,
        status="completed",
        output={
            "tool": str(decision.tool),
            "new_evidence": len(new_ids),
            "rationale": decision.rationale,
        },
        usages=usages,
    )
    update: dict[str, Any] = {
        "tool_results": results,
        "seen_calls": seen,
        "no_new_evidence": no_new,
        "investigation_steps": investigation_steps + 1,
        "budget": budget.to_state(),
        "step": step + 1,
        "phase": "investigating",
    }
    if no_new >= 2:
        update.update(
            {
                "stop_reason": "no_new_evidence",
                "phase": "stopped",
            }
        )
    return update
