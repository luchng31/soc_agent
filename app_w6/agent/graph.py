"""The multi-agent triage graph.

Only the deterministic load step and the LLM triage node are wired here.  The
graph accepts an optional checkpointer; when one is supplied, the thread id is
the case id so a redelivered job can resume instead of re-running the model.
"""

from __future__ import annotations

import logging
from typing import Any

from langgraph.graph import END, START, StateGraph

from ..config import Settings
from .budget import Budget
from .checkpoint import verify_resume_version
from .llm import LlmClient
from .nodes.common import case_alerts
from .nodes.investigator import run_investigator_step
from .nodes.planner import run_planner
from .nodes.responder import run_responder
from .nodes.triage import TriageNotFound, run_triage
from .nodes.verifier import run_verifier
from .recovery import mark_needs_human
from .state import AgentState
from .tools import ToolGateway

logger = logging.getLogger("soc_agent.w6.agent.graph")


def build_graph(
    settings: Settings,
    llm: LlmClient,
    conn: Any,
    checkpointer: Any | None = None,
) -> Any:
    def load_case(state: AgentState) -> dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM cases WHERE id = ?", (state["case_id"],)
        ).fetchone()
        if row is None:
            raise TriageNotFound("case not found")
        return {
            "phase": str(row["status"]),
            "severity": str(row["severity"]),
            "state_version": int(row["state_version"]),
        }

    def triage(state: AgentState) -> dict[str, Any]:
        output = run_triage(
            conn,
            settings,
            llm,
            state["case_id"],
            state["trace_id"],
            state["actor"],
            step=int(state.get("step", 1)),
        )
        return {
            "phase": "triaged",
            "triage": output,
            "step": int(state.get("step", 1)) + 1,
        }

    graph = StateGraph(AgentState)
    graph.add_node("load_case", load_case)
    graph.add_node("triage", triage)
    graph.add_edge(START, "load_case")
    graph.add_edge("load_case", "triage")
    graph.add_edge("triage", END)
    return graph.compile(checkpointer=checkpointer)


def build_case_graph(
    settings: Settings,
    llm: LlmClient,
    conn: Any,
    gateway: ToolGateway,
    checkpointer: Any | None = None,
) -> Any:
    """Planner -> Investigator loop -> Verifier -> Responder."""

    def load_case(state: AgentState) -> dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM cases WHERE id = ?", (state["case_id"],)
        ).fetchone()
        if row is None:
            raise TriageNotFound("case not found")
        status = str(row["status"])
        budget = Budget.from_state(state.get("budget"))
        if status in {"awaiting_approval", "needs_human", "closed", "contained", "executing"}:
            return {
                "phase": status,
                "stop_reason": f"already_{status}",
                "budget": budget.to_state(),
            }
        return {
            "phase": status,
            "severity": str(row["severity"]),
            "state_version": int(row["state_version"]),
            "alerts": case_alerts(conn, state["case_id"]),
            "budget": budget.to_state(),
        }

    def triage(state: AgentState) -> dict[str, Any]:
        try:
            output = run_triage(
                conn,
                settings,
                llm,
                state["case_id"],
                state["trace_id"],
                state["actor"],
                step=int(state.get("step", 1)),
            )
        except Exception as exc:
            return {"stop_reason": "triage_failed", "error": str(exc)[:500]}
        return {
            "phase": "triaged",
            "triage": output,
            "step": int(state.get("step", 1)) + 1,
        }

    def planner(state: AgentState) -> dict[str, Any]:
        try:
            return run_planner(
                conn,
                settings,
                llm,
                state["case_id"],
                state["trace_id"],
                state["actor"],
                step=int(state.get("step", 1)),
                budget=Budget.from_state(state.get("budget")),
                feedback=list(state.get("verification_feedback") or []),
            )
        except Exception as exc:
            text = str(exc)
            reason = text if text.startswith("budget:") else "planner_failed"
            return {"stop_reason": reason, "error": text[:500]}

    def investigator(state: AgentState) -> dict[str, Any]:
        allowed = [
            name
            for name in list(state.get("allowed_tools", []))
            if name != "propose_action"
        ]
        gateway.allow(allowed)
        try:
            return run_investigator_step(conn, settings, llm, gateway, state)
        except Exception as exc:
            logger.exception("investigator step failed")
            return {
                "stop_reason": "investigator_failed",
                "error": str(exc)[:500],
                "phase": "stopped",
            }

    def verifier(state: AgentState) -> dict[str, Any]:
        try:
            return run_verifier(
                conn,
                settings,
                state["case_id"],
                state["trace_id"],
                state["actor"],
                list(state.get("claim_drafts", [])),
                step=int(state.get("step", 1)),
                budget=Budget.from_state(state.get("budget")),
                rounds=int(state.get("reinvestigate_rounds", 0)),
                max_rounds=int(settings.agent_max_reinvestigations),
            )
        except Exception as exc:
            logger.exception("verifier failed")
            return {
                "stop_reason": "verifier_failed",
                "error": str(exc)[:500],
                "phase": "stopped",
            }

    def responder(state: AgentState) -> dict[str, Any]:
        try:
            return run_responder(conn, settings, llm, gateway, state)
        except Exception as exc:
            logger.exception("responder failed")
            return {
                "stop_reason": "responder_failed",
                "error": str(exc)[:500],
                "phase": "stopped",
            }

    def needs_human(state: AgentState) -> dict[str, Any]:
        reason = str(state.get("stop_reason") or "agent_stop")
        mark_needs_human(
            conn,
            state["case_id"],
            state["trace_id"],
            "service:worker",
            reason,
        )
        return {"phase": "needs_human"}

    def route_load(state: AgentState) -> str:
        reason = state.get("stop_reason")
        if reason:
            return "end" if str(reason).startswith("already_") else "needs_human"
        return "triage" if state.get("phase") == "new" else "planner"

    def route_after(state: AgentState, next_node: str) -> str:
        return "needs_human" if state.get("stop_reason") else next_node

    def route_investigator(state: AgentState) -> str:
        if state.get("stop_reason"):
            return "needs_human"
        return "verifier" if state.get("phase") == "investigated" else "investigator"

    def route_verifier(state: AgentState) -> str:
        if state.get("stop_reason"):
            return "needs_human"
        if state.get("phase") == "needs_evidence":
            return "planner"
        return "responder"

    def route_responder(state: AgentState) -> str:
        if state.get("stop_reason") and state.get("phase") not in {
            "needs_human",
            "awaiting_approval",
        }:
            return "needs_human"
        return "end"

    graph = StateGraph(AgentState)
    graph.add_node("load_case", load_case)
    graph.add_node("triage", triage)
    graph.add_node("planner", planner)
    graph.add_node("investigator", investigator)
    graph.add_node("verifier", verifier)
    graph.add_node("responder", responder)
    graph.add_node("needs_human", needs_human)

    graph.add_edge(START, "load_case")
    graph.add_conditional_edges(
        "load_case",
        route_load,
        {
            "triage": "triage",
            "planner": "planner",
            "needs_human": "needs_human",
            "end": END,
        },
    )
    graph.add_conditional_edges(
        "triage",
        lambda state: route_after(state, "planner"),
        {"planner": "planner", "needs_human": "needs_human"},
    )
    graph.add_conditional_edges(
        "planner",
        lambda state: route_after(state, "investigator"),
        {"investigator": "investigator", "needs_human": "needs_human"},
    )
    graph.add_conditional_edges(
        "investigator",
        route_investigator,
        {
            "investigator": "investigator",
            "verifier": "verifier",
            "needs_human": "needs_human",
        },
    )
    graph.add_conditional_edges(
        "verifier",
        route_verifier,
        {
            "planner": "planner",
            "responder": "responder",
            "needs_human": "needs_human",
        },
    )
    graph.add_conditional_edges(
        "responder",
        route_responder,
        {"end": END, "needs_human": "needs_human"},
    )
    graph.add_edge("needs_human", END)
    return graph.compile(checkpointer=checkpointer)


def run_agent_triage(
    conn: Any,
    settings: Settings,
    llm: LlmClient,
    case_id: str,
    trace_id: str,
    actor: str,
    checkpointer: Any | None = None,
) -> dict[str, Any]:
    graph = build_graph(settings, llm, conn, checkpointer=checkpointer)
    config = {"configurable": {"thread_id": case_id}}
    if checkpointer is not None:
        snapshot = graph.get_state(config)
        if getattr(snapshot, "next", None):
            # A crashed run has pending steps in the checkpoint; continue it
            # as-is so budget/step counters are not reset by fresh input.
            verify_resume_version(snapshot.values, _case_version(conn, case_id))
            return graph.invoke(None, config=config)
        row = conn.execute(
            "SELECT state_version FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is not None:
            verify_resume_version(snapshot.values, int(row["state_version"]))
    return graph.invoke(
        {
            "case_id": case_id,
            "trace_id": trace_id,
            "actor": actor,
            "step": 1,
            "max_steps": 1,
        },
        config=config,
    )


def _case_version(conn: Any, case_id: str) -> int:
    row = conn.execute(
        "SELECT state_version FROM cases WHERE id = ?", (case_id,)
    ).fetchone()
    if row is None:
        raise TriageNotFound("case not found")
    return int(row["state_version"])


def run_agent_case(
    conn: Any,
    settings: Settings,
    llm: LlmClient,
    case_id: str,
    trace_id: str,
    actor: str,
    checkpointer: Any | None = None,
) -> dict[str, Any]:
    budget = Budget.from_settings(settings)
    gateway = ToolGateway(
        conn,
        settings,
        case_id=case_id,
        trace_id=trace_id,
        actor=actor,
        budget=budget,
    )
    graph = build_case_graph(
        settings, llm, conn, gateway, checkpointer=checkpointer
    )
    config = {"configurable": {"thread_id": f"{case_id}:case"}}
    if checkpointer is not None:
        snapshot = graph.get_state(config)
        if getattr(snapshot, "next", None):
            # A crashed run has pending steps in the checkpoint; continue it
            # as-is so budget/step counters are not reset by fresh input.
            verify_resume_version(
                snapshot.values, _case_version(conn, case_id)
            )
            return graph.invoke(None, config=config)
        row = conn.execute(
            "SELECT state_version FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is not None:
            verify_resume_version(snapshot.values, int(row["state_version"]))
    return graph.invoke(
        {
            "case_id": case_id,
            "trace_id": trace_id,
            "actor": actor,
            "step": 1,
            "budget": budget.to_state(),
            "reinvestigate_rounds": 0,
            "verification_feedback": [],
        },
        config=config,
    )
