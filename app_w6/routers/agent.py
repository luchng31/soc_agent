"""Multi-agent HTTP surface.

The request only validates and enqueues; the graph runs in the worker or in a
FastAPI background task when Redis is disabled.  The route never waits for an
LLM call.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, Request

from app_bare import server as core

from ..auth import Identity, require_read, require_triage
from ..config import Settings
from ..deps import get_db, get_services, get_settings
from ..deps import trace_id as trace_id_dependency
from ..errors import ApiError
from ..jobs import run_agent_case_job, run_agent_triage_job
from ..services import Services
from ..services.queue import QueueUnavailable

logger = logging.getLogger("soc_agent.w6.agent")
router = APIRouter(tags=["agent"])


def _parse_uuid(value: str, field: str) -> str:
    try:
        return core.parse_uuid(value, field)
    except core.ValidationError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


@router.post("/v1/cases/{case_id}/agent/triage", status_code=202)
def start_agent_triage(
    case_id: str,
    background_tasks: BackgroundTasks,
    request: Request,
    identity: Identity = Depends(require_triage),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    row = conn.execute("SELECT status FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "case not found")
    if str(row["status"]) != "new":
        raise ApiError(
            409,
            "CONFLICT",
            f"agent triage not allowed from status {row['status']}",
        )
    if not settings.llm_api_key:
        raise ApiError(503, "LLM_NOT_CONFIGURED", "SOC_LLM_API_KEY is not set")

    llm = getattr(request.app.state, "llm", None)
    if services.queue.enabled:
        try:
            message_id = services.queue.enqueue(
                case_id,
                trace_id,
                identity.actor_id,
                kind="agent",
                node="triage",
            )
        except QueueUnavailable as exc:
            logger.warning("queue unavailable, running triage in-process: %s", exc)
        else:
            return {
                "case_id": case_id,
                "node": "triage",
                "queued": True,
                "message_id": message_id,
            }

    background_tasks.add_task(
        run_agent_triage_job,
        settings,
        services,
        case_id,
        trace_id,
        identity.actor_id,
        llm,
    )
    return {
        "case_id": case_id,
        "node": "triage",
        "queued": False,
        "message_id": None,
    }


@router.post("/v1/cases/{case_id}/agent/run", status_code=202)
def start_agent_case(
    case_id: str,
    background_tasks: BackgroundTasks,
    request: Request,
    identity: Identity = Depends(require_triage),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    row = conn.execute("SELECT status FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "case not found")
    status = str(row["status"])
    if status not in {"new", "triaged", "investigating", "verifying"}:
        raise ApiError(
            409,
            "CONFLICT",
            f"agent run not allowed from status {status}",
        )
    if not settings.llm_api_key:
        raise ApiError(503, "LLM_NOT_CONFIGURED", "SOC_LLM_API_KEY is not set")

    llm = getattr(request.app.state, "llm", None)
    if services.queue.enabled:
        try:
            message_id = services.queue.enqueue(
                case_id,
                trace_id,
                identity.actor_id,
                kind="agent",
                node="case",
            )
        except QueueUnavailable as exc:
            logger.warning("queue unavailable, running agent case in-process: %s", exc)
        else:
            return {
                "case_id": case_id,
                "node": "case",
                "queued": True,
                "message_id": message_id,
            }

    background_tasks.add_task(
        run_agent_case_job,
        settings,
        services,
        case_id,
        trace_id,
        identity.actor_id,
        llm,
    )
    return {
        "case_id": case_id,
        "node": "case",
        "queued": False,
        "message_id": None,
    }


@router.get("/v1/cases/{case_id}/agent/runs")
def list_agent_runs(
    case_id: str,
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    if (
        conn.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone()
        is None
    ):
        raise ApiError(404, "NOT_FOUND", "case not found")
    rows = conn.execute(
        "SELECT run_id, node, agent, node_run_id, step, status, model, "
        " prompt_version, output_json, error, input_tokens, output_tokens, "
        " latency_ms, started_at, finished_at "
        "FROM agent_runs WHERE case_id = ? ORDER BY started_at ASC",
        (case_id,),
    ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        raw = row["output_json"]
        try:
            output = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            output = None
        items.append(
            {
                "run_id": row["run_id"],
                "node": row["node"],
                "agent": row["agent"],
                "node_run_id": row["node_run_id"],
                "step": int(row["step"]),
                "status": row["status"],
                "model": row["model"],
                "prompt_version": row["prompt_version"],
                "output": output,
                "error": row["error"],
                "input_tokens": int(row["input_tokens"]),
                "output_tokens": int(row["output_tokens"]),
                "latency_ms": row["latency_ms"],
                "started_at": row["started_at"],
                "finished_at": row["finished_at"],
            }
        )
    return {"items": items}
