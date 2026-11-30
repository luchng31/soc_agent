"""Shared persistence helpers for the multi-agent nodes.

Every node attempt gets one ``agent_runs`` row, its LLM usages go to
``llm_calls``, and one ``agent.step`` event goes into the hash-chained audit.
The model call itself always happens outside the database transaction.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any

from app_bare import server as core

from ..metrics import METRICS
from .llm import LlmUsage


class NodeConflict(RuntimeError):
    pass


class CaseTransitionConflict(NodeConflict):
    pass


@dataclass
class NodeRun:
    case_id: str
    trace_id: str
    actor: str
    node: str
    agent: str
    step: int
    model: str
    prompt_version: str
    node_run_id: str
    started_at: str
    started: float

    def duration_ms(self) -> int:
        return max(int((time.monotonic() - self.started) * 1000), 1)


def start_node(
    conn: Any,
    *,
    case_id: str,
    trace_id: str,
    actor: str,
    node: str,
    agent: str,
    step: int,
    model: str,
    prompt_version: str,
) -> NodeRun:
    return NodeRun(
        case_id=case_id,
        trace_id=trace_id,
        actor=actor,
        node=node,
        agent=agent,
        step=max(int(step), 1),
        model=model,
        prompt_version=prompt_version,
        node_run_id=f"{node}:{case_id}:{uuid.uuid4()}",
        started_at=core.now_iso(),
        started=time.monotonic(),
    )


def _insert_llm_call(
    conn: Any, case_id: str, trace_id: str, agent: str, usage: LlmUsage
) -> None:
    conn.execute(
        "INSERT INTO llm_calls "
        "(call_id, case_id, trace_id, agent, model, prompt_hash, response_hash, "
        " input_tokens, output_tokens, latency_ms, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            usage.call_id,
            case_id,
            trace_id,
            agent,
            usage.model,
            usage.prompt_hash,
            usage.response_hash,
            usage.input_tokens,
            usage.output_tokens,
            usage.latency_ms,
            core.now_iso(),
        ),
    )


def _insert_agent_run(
    conn: Any,
    run: NodeRun,
    *,
    status: str,
    output: dict[str, Any] | None,
    error: str | None,
    usages: list[LlmUsage],
    duration_ms: int,
) -> str:
    run_id = str(uuid.uuid4())
    conn.execute(
        "INSERT INTO agent_runs "
        "(run_id, case_id, node, agent, node_run_id, step, status, model, "
        " prompt_version, input_hash, output_json, error, llm_call_id, "
        " input_tokens, output_tokens, latency_ms, started_at, finished_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            run_id,
            run.case_id,
            run.node,
            run.agent,
            run.node_run_id,
            run.step,
            status,
            run.model,
            run.prompt_version,
            usages[-1].prompt_hash if usages else None,
            core.canonical_json(output) if output is not None else None,
            error,
            usages[-1].call_id if usages else None,
            sum(item.input_tokens for item in usages),
            sum(item.output_tokens for item in usages),
            duration_ms,
            run.started_at,
            core.now_iso(),
        ),
    )
    return run_id


def persist_node(
    conn: Any,
    run: NodeRun,
    *,
    status: str,
    output: dict[str, Any] | None = None,
    error: Exception | None = None,
    usages: list[LlmUsage] | None = None,
    audit_status: str | None = None,
) -> None:
    usages = usages or []
    duration_ms = run.duration_ms()
    error_text = str(error)[:1200] if error is not None else None
    token_delta = sum(item.input_tokens + item.output_tokens for item in usages)
    try:
        conn.execute("BEGIN IMMEDIATE")
        for usage in usages:
            _insert_llm_call(conn, run.case_id, run.trace_id, run.agent, usage)
        _insert_agent_run(
            conn,
            run,
            status=status,
            output=output,
            error=error_text,
            usages=usages,
            duration_ms=duration_ms,
        )
        core.append_audit(
            conn,
            run.case_id,
            run.trace_id,
            run.actor,
            "agent.step",
            {
                "agent": run.agent,
                "node": run.node,
                "step": run.step,
                "status": audit_status or status,
                "duration_ms": duration_ms,
                "token_delta": token_delta,
                "model": run.model,
                "prompt_version": run.prompt_version,
                "error": type(error).__name__ if error is not None else None,
                "message": error_text[:500] if error_text else None,
                "stop_reason": (output or {}).get("stop_reason"),
            },
        )
        conn.execute("COMMIT")
        METRICS.observe_agent(run.node, status)
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        METRICS.observe_agent(run.node, "failed")
        raise


def transition_case(
    conn: Any,
    case_id: str,
    *,
    from_statuses: tuple[str, ...],
    to_status: str,
    trace_id: str,
    actor: str,
    expected_version: int | None = None,
    reason: str | None = None,
) -> int:
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT status, state_version FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is None:
            raise CaseTransitionConflict("case not found")
        current = str(row["status"])
        version = int(row["state_version"])
        if current not in from_statuses:
            raise CaseTransitionConflict(
                f"case status {current} not in {from_statuses}"
            )
        if expected_version is not None and version != expected_version:
            raise CaseTransitionConflict("case state_version changed")
        new_version = version + 1
        updated = conn.execute(
            "UPDATE cases SET status = ?, state_version = ?, updated_at = ? "
            "WHERE id = ? AND status = ? AND state_version = ?",
            (to_status, new_version, core.now_iso(), case_id, current, version),
        )
        if updated.rowcount != 1:
            raise CaseTransitionConflict("case update lost a race")
        payload: dict[str, Any] = {"from": current, "to": to_status}
        if reason:
            payload["reason"] = reason[:500]
        core.append_audit(
            conn, case_id, trace_id, actor, "case.status_changed", payload
        )
        conn.execute("COMMIT")
        return new_version
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise


def latest_completed(conn: Any, case_id: str, node: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT output_json FROM agent_runs "
        "WHERE case_id = ? AND node = ? AND status = 'completed' "
        "ORDER BY started_at DESC LIMIT 1",
        (case_id, node),
    ).fetchone()
    if row is None or not row["output_json"]:
        return None
    try:
        import json

        value = json.loads(str(row["output_json"]))
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None
