"""Planner node: turn a triaged case into a bounded tool plan."""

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
from ..state import PlannerOutput
from ..tools import TOOLS, tool_catalog
from .common import (
    case_alerts,
    case_row,
    latest_triage,
    system_prompt,
    untrusted,
    usage_tokens,
)

PLANNER_AGENT = "planner"
PLANNER_NODE = "planner"
PLANNER_PROMPT_VERSION = "planner-v2"


class PlannerError(RuntimeError):
    pass


class PlannerConflict(PlannerError):
    pass


def run_planner(
    conn: Any,
    settings: Settings,
    llm: LlmClient,
    case_id: str,
    trace_id: str,
    actor: str,
    step: int = 1,
    budget: Budget | None = None,
    feedback: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    case = case_row(conn, case_id)
    status = str(case["status"])
    if status not in {"triaged", "investigating", "verifying"}:
        raise PlannerConflict(f"planner not allowed from status {status}")
    alerts = case_alerts(conn, case_id)
    if not alerts:
        raise PlannerConflict("case has no alerts")

    budget = budget or Budget.from_settings(settings)
    try:
        budget.check()
    except BudgetExceeded as exc:
        raise PlannerError(f"budget:{exc.reason}") from exc

    run = start_node(
        conn,
        case_id=case_id,
        trace_id=trace_id,
        actor=actor,
        node=PLANNER_NODE,
        agent=PLANNER_AGENT,
        step=step,
        model=settings.llm_model,
        prompt_version=PLANNER_PROMPT_VERSION,
    )
    payload = {
        "case": {
            "case_id": case["id"],
            "title": case["title"],
            "status": case["status"],
            "severity": case["severity"],
            "scenario_id": case["scenario_id"],
            "created_at": case["created_at"],
        },
        "alerts": alerts,
        "triage": latest_triage(conn, case_id),
        "tools": tool_catalog(),
        "verification_feedback": feedback or [],
    }
    system = system_prompt("planner_v2.md")
    user = untrusted(payload)
    try:
        budget.check_input(estimate_tokens(system) + estimate_tokens(user))
    except BudgetExceeded as exc:
        persist_node(
            conn,
            run,
            status="failed",
            error=exc,
            audit_status="stopped",
        )
        raise PlannerError(f"budget:{exc.reason}") from exc
    try:
        result = llm.complete_json(
            system_prompt=system,
            user_prompt=user,
            schema=PlannerOutput,
            agent=PLANNER_AGENT,
        )
    except Exception as exc:
        persist_node(
            conn,
            run,
            status="failed",
            error=exc,
            usages=list(getattr(exc, "usages", []) or []),
        )
        raise

    usages = result.usages
    try:
        budget.add_tokens(usage_tokens(usages))
        budget.add_step()
    except BudgetExceeded as exc:
        persist_node(
            conn,
            run,
            status="failed",
            error=exc,
            usages=usages,
            audit_status="stopped",
        )
        raise PlannerError(f"budget:{exc.reason}") from exc

    output = result.output.model_dump()
    unknown = sorted(set(output["allowed_tools"]) - set(TOOLS))
    if unknown:
        exc = PlannerError(f"unknown tools: {unknown}")
        persist_node(conn, run, status="failed", error=exc, usages=usages)
        raise exc

    try:
        new_version = transition_case(
            conn,
            case_id,
            from_statuses=("triaged", "investigating", "verifying"),
            to_status="investigating",
            trace_id=trace_id,
            actor=actor,
            expected_version=int(case["state_version"]),
            reason="planner",
        )
    except CaseTransitionConflict as exc:
        persist_node(conn, run, status="failed", error=exc, usages=usages)
        raise PlannerError(str(exc)) from exc

    persist_node(conn, run, status="completed", output=output, usages=usages)
    return {
        "plan": output,
        "allowed_tools": output["allowed_tools"],
        "phase": "investigating",
        "budget": budget.to_state(),
        "step": step + 1,
        "state_version": new_version,
        "investigation_steps": 0,
        "no_new_evidence": 0,
        "seen_calls": [],
        "claim_drafts": [],
        "verification_feedback": feedback or [],
    }
