"""Background investigation jobs shared by the API and the Redis worker."""

from __future__ import annotations

import logging
from typing import Any

from app_bare import investigator
from app_bare import server as core

from .config import Settings
from .services import Services
from .services.graph import GraphUnavailable

logger = logging.getLogger("soc_agent.w6.jobs")


def case_reentry_status(conn: Any, case_id: str) -> str | None:
    """Return the case status when a queued job must not run again.

    Terminal or human-gated states are never re-entered by a queue retry;
    an in-flight state is skipped so a retry cannot run concurrently with
    the original execution.
    """

    row = conn.execute(
        "SELECT status FROM cases WHERE id = ?", (case_id,)
    ).fetchone()
    if row is None:
        return None
    status = str(row["status"])
    if status in {"closed", "contained"}:
        return status
    if status in {"investigating", "verifying"}:
        return status
    return None


def mark_verifying(
    conn: Any, case_id: str, trace_id: str, actor: str
) -> bool:
    """Move an investigating case to verifying after a successful run."""

    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT status FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if row is None or str(row["status"]) != "investigating":
            conn.execute("ROLLBACK")
            return False
        updated = conn.execute(
            "UPDATE cases SET status = 'verifying', updated_at = ?, "
            " state_version = state_version + 1 "
            "WHERE id = ? AND status = 'investigating'",
            (core.now_iso(), case_id),
        )
        if updated.rowcount != 1:
            conn.execute("ROLLBACK")
            return False
        core.append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "case.status_changed",
            {
                "from": "investigating",
                "to": "verifying",
                "trigger": "investigation",
            },
        )
        conn.execute("COMMIT")
        return True
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise


def sync_case_safe(services: Services, conn: Any, case_id: str) -> None:
    if not services.graph.enabled:
        return
    try:
        services.graph.sync_case(conn, case_id)
    except GraphUnavailable as exc:
        logger.warning("graph sync failed for %s: %s", case_id, exc)
        _mark_graph_dirty(services, case_id, str(exc))


def _mark_graph_dirty(services: Services, case_id: str, error: str) -> None:
    """Record a failed graph sync so it can be reconciled later."""
    try:
        queue = services.queue
        if not queue.enabled:
            return
        client = queue.connect()
        client.sadd("soc:graph:dirty", case_id)
    except Exception:
        logger.exception("failed to mark graph-dirty for %s", case_id)


def run_investigation_job(
    settings: Settings,
    services: Services,
    case_id: str,
    trace_id: str,
    actor: str = "service:investigator",
) -> dict[str, Any] | None:
    """Run one investigation with its own DB connection.

    Returns the investigator summary, or ``None`` when the job failed.  The
    worker still acknowledges the stream entry so a poison message cannot
    loop forever; failures are audited by ``record_failure``.
    """

    conn = core.connect(settings.db_target)
    try:
        skipped = case_reentry_status(conn, case_id)
        if skipped is not None:
            logger.info(
                "investigation job skipped, case %s is %s", case_id, skipped
            )
            return None
        try:
            summary = investigator.run_investigation(
                conn, case_id, trace_id, actor
            )
        except Exception as exc:
            if not getattr(exc, "audited", False):
                try:
                    investigator.record_failure(
                        conn, case_id, trace_id, actor, str(exc)
                    )
                except Exception:
                    logger.exception("failed to record investigation failure")
            logger.exception("investigation failed for %s", case_id)
            return None
        mark_verifying(conn, case_id, trace_id, actor)
        sync_case_safe(services, conn, case_id)
        return summary
    finally:
        conn.close()


def run_agent_triage_job(
    settings: Settings,
    services: Services,
    case_id: str,
    trace_id: str,
    actor: str,
    llm: Any | None = None,
) -> dict[str, Any] | None:
    """Run the triage graph with its own connection and model client.

    LLM failures are recorded by the node itself; this wrapper only logs and
    returns ``None`` so a poison stream entry is still acknowledged.
    """

    from .agent.checkpoint import CheckpointConflict, open_checkpointer
    from .agent.graph import run_agent_triage
    from .agent.llm import build_llm
    from .agent.recovery import mark_needs_human

    conn = core.connect(settings.db_target)
    try:
        skipped = case_reentry_status(conn, case_id)
        if skipped is not None:
            logger.info(
                "agent triage job skipped, case %s is %s", case_id, skipped
            )
            return None
        client = llm if llm is not None else build_llm(settings)
        try:
            with open_checkpointer(settings) as checkpointer:
                result = run_agent_triage(
                    conn,
                    settings,
                    client,
                    case_id,
                    trace_id,
                    actor,
                    checkpointer=checkpointer,
                )
        except CheckpointConflict as exc:
            logger.warning("checkpoint conflict for %s: %s", case_id, exc)
            try:
                mark_needs_human(
                    conn,
                    case_id,
                    trace_id,
                    "service:worker",
                    f"checkpoint_conflict: {exc}",
                )
            except Exception:
                logger.exception("failed to mark %s needs_human", case_id)
            return None
        except Exception:
            logger.exception("agent triage failed for %s", case_id)
            return None
        sync_case_safe(services, conn, case_id)
        return result
    finally:
        conn.close()


def run_agent_case_job(
    settings: Settings,
    services: Services,
    case_id: str,
    trace_id: str,
    actor: str,
    llm: Any | None = None,
) -> dict[str, Any] | None:
    """Run the full Planner/Investigator/Verifier/Responder graph."""

    from .agent.checkpoint import CheckpointConflict, open_checkpointer
    from .agent.graph import run_agent_case
    from .agent.llm import build_llm
    from .agent.recovery import mark_needs_human

    conn = core.connect(settings.db_target)
    try:
        skipped = case_reentry_status(conn, case_id)
        if skipped is not None:
            logger.info(
                "agent case job skipped, case %s is %s", case_id, skipped
            )
            return None
        client = llm if llm is not None else build_llm(settings)
        try:
            with open_checkpointer(settings) as checkpointer:
                result = run_agent_case(
                    conn,
                    settings,
                    client,
                    case_id,
                    trace_id,
                    actor,
                    checkpointer=checkpointer,
                )
        except CheckpointConflict as exc:
            logger.warning("checkpoint conflict for %s: %s", case_id, exc)
            try:
                mark_needs_human(
                    conn,
                    case_id,
                    trace_id,
                    "service:worker",
                    f"checkpoint_conflict: {exc}",
                )
            except Exception:
                logger.exception("failed to mark %s needs_human", case_id)
            return None
        except Exception:
            logger.exception("agent case failed for %s", case_id)
            return None
        sync_case_safe(services, conn, case_id)
        return result
    finally:
        conn.close()


def run_agent_job(
    settings: Settings,
    services: Services,
    case_id: str,
    trace_id: str,
    actor: str,
    node: str = "triage",
) -> dict[str, Any] | None:
    if node == "triage":
        return run_agent_triage_job(
            settings, services, case_id, trace_id, actor
        )
    if node == "case":
        return run_agent_case_job(
            settings, services, case_id, trace_id, actor
        )
    raise ValueError(f"unknown agent node: {node}")
