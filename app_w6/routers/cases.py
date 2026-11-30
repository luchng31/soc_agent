"""Alert ingestion, case queue, investigation, audit and report routes."""

from __future__ import annotations

import logging
import sqlite3
import uuid
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Query,
    Response,
)
from fastapi.responses import PlainTextResponse

from app_bare import api_views
from app_bare import case_ops
from app_bare import cev
from app_bare import investigator
from app_bare import server as core

from ..auth import (
    Identity,
    require_alert_ingest,
    require_analyst,
    require_permission,
    require_read,
    require_triage,
)
from ..config import Settings
from ..deps import (
    get_db,
    get_services,
    get_settings,
    trace_id as trace_id_dependency,
)
from ..errors import ApiError
from ..jobs import run_investigation_job, sync_case_safe
from ..schemas import (
    AlertIn,
    CaseUpdateIn,
    CloseCaseIn,
    CommentIn,
    InvestigationIn,
    TriageIn,
)
from ..services import Services
from ..services.graph import GraphUnavailable
from ..services.object_store import ObjectStoreUnavailable
from ..services.queue import QueueUnavailable

logger = logging.getLogger("soc_agent.w6.cases")
router = APIRouter(tags=["cases"])

CLOSE_ALLOWED_STATUSES = {
    "triaged",
    "awaiting_approval",
    "contained",
    "needs_human",
}


def _case_row(conn: Any, case_id: str) -> Any:
    row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "case not found")
    return row


def _parse_uuid(value: str, field: str) -> str:
    try:
        return core.parse_uuid(value, field)
    except core.ValidationError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


def _schedule_investigation(
    settings: Settings,
    services: Services,
    background_tasks: BackgroundTasks,
    case_id: str,
    trace: str,
    actor: str,
) -> str | None:
    if services.queue.enabled:
        try:
            return services.queue.enqueue(case_id, trace, actor)
        except QueueUnavailable as exc:
            logger.warning("queue unavailable, falling back to in-process job: %s", exc)
    background_tasks.add_task(
        run_investigation_job, settings, services, case_id, trace, actor
    )
    return None


@router.post("/v1/alerts", status_code=202)
def ingest_alert(
    payload: AlertIn,
    background_tasks: BackgroundTasks,
    response: Response,
    identity: Identity = Depends(require_alert_ingest),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    try:
        alert = core.validate_alert(payload.model_dump())
    except core.ValidationError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc

    existing = conn.execute(
        "SELECT id, case_id FROM alerts WHERE source = ? AND dedup_key = ?",
        (alert["source"], alert["dedup_key"]),
    ).fetchone()
    if existing is not None:
        return {
            "alert_id": existing["id"],
            "case_id": existing["case_id"],
            "deduplicated": True,
        }

    case_id = str(uuid.uuid4())
    timestamp = core.now_iso()
    if services.objects.enabled:
        try:
            object_ref = services.objects.put_alert_raw(
                case_id, alert["alert_id"], alert
            )
        except ObjectStoreUnavailable as exc:
            logger.warning("raw alert object upload failed: %s", exc)
        else:
            alert["labels"] = {**alert["labels"], "raw_object_ref": object_ref}

    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO cases "
            "(id, title, status, severity, scenario_id, created_at, updated_at) "
            "VALUES (?, ?, 'new', ?, NULL, ?, ?)",
            (
                case_id,
                f"{alert['source']}: {alert['title']}",
                alert["severity"],
                timestamp,
                timestamp,
            ),
        )
        conn.execute(
            "INSERT INTO alerts "
            "(id, case_id, source, source_type, rule_id, title, description, "
            " severity, observed_at, ingested_at, raw_ref, dedup_key, payload, "
            " labels, taint) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                alert["alert_id"],
                case_id,
                alert["source"],
                alert["source_type"],
                alert["rule_id"],
                alert["title"],
                alert["description"],
                alert["severity"],
                alert["observed_at"],
                timestamp,
                alert["raw_ref"],
                alert["dedup_key"],
                core.canonical_json(alert),
                core.canonical_json(alert["labels"]),
                alert["taint"],
            ),
        )
        core.append_audit(
            conn,
            case_id,
            trace_id,
            identity.actor_id,
            "case.created",
            {
                "alert_id": alert["alert_id"],
                "title": alert["title"],
                "severity": alert["severity"],
            },
        )
        core.append_audit(
            conn,
            case_id,
            trace_id,
            identity.actor_id,
            "alert.ingested",
            {
                "alert_id": alert["alert_id"],
                "source": alert["source"],
                "source_type": alert["source_type"],
                "dedup_key": alert["dedup_key"],
                "severity": alert["severity"],
                "observed_at": alert["observed_at"],
                "raw_ref": alert["raw_ref"],
            },
        )
        conn.execute("COMMIT")
    except sqlite3.IntegrityError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        existing = conn.execute(
            "SELECT id, case_id FROM alerts WHERE source = ? AND dedup_key = ?",
            (alert["source"], alert["dedup_key"]),
        ).fetchone()
        if existing is None:
            raise ApiError(409, "CONFLICT", "alert id or dedup key conflict")
        return {
            "alert_id": existing["id"],
            "case_id": existing["case_id"],
            "deduplicated": True,
        }
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise

    sync_case_safe(services, conn, case_id)
    if settings.auto_investigation and settings.loghub_url:
        _schedule_investigation(
            settings,
            services,
            background_tasks,
            case_id,
            trace_id,
            "service:investigator",
        )
    return {
        "alert_id": alert["alert_id"],
        "case_id": case_id,
        "deduplicated": False,
    }


@router.get("/v1/cases")
def list_cases(
    status: str | None = None,
    severity: str | None = None,
    scenario_id: str | None = None,
    assignee: str | None = None,
    unassigned: bool = False,
    sla: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=20, ge=1, le=100),
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    if status is not None and status not in core.CASE_STATUSES:
        raise ApiError(400, "VALIDATION_ERROR", "invalid status")
    if severity is not None and severity not in core.SEVERITIES:
        raise ApiError(400, "VALIDATION_ERROR", "invalid severity")
    if unassigned and assignee:
        raise ApiError(
            400,
            "VALIDATION_ERROR",
            "assignee and unassigned are mutually exclusive",
        )
    if sla is not None and sla not in {"breached", "due"}:
        raise ApiError(400, "VALIDATION_ERROR", "sla must be breached or due")
    offset = 0
    if cursor:
        try:
            offset = core.decode_cursor(cursor)
        except core.ValidationError as exc:
            raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc

    clauses: list[str] = []
    values: list[object] = []
    if status:
        clauses.append("status = ?")
        values.append(status)
    if severity:
        clauses.append("severity = ?")
        values.append(severity)
    if scenario_id:
        clauses.append("scenario_id = ?")
        values.append(scenario_id)
    if assignee:
        clauses.append("assignee = ?")
        values.append(assignee)
    if unassigned:
        clauses.append("(assignee IS NULL OR assignee = '')")
    if sla == "breached":
        clauses.append("sla_due_at IS NOT NULL AND sla_due_at < ?")
        values.append(core.now_iso())
    elif sla == "due":
        clauses.append("sla_due_at IS NOT NULL AND sla_due_at >= ?")
        values.append(core.now_iso())
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = conn.execute(
        f"SELECT * FROM cases {where} "
        "ORDER BY updated_at DESC, id ASC LIMIT ? OFFSET ?",
        (*values, limit, offset),
    ).fetchall()
    total = int(
        conn.execute(
            f"SELECT COUNT(*) AS n FROM cases {where}", tuple(values)
        ).fetchone()["n"]
    )
    payload: dict[str, Any] = {
        "items": [core.case_dict(conn, row) for row in rows]
    }
    next_offset = offset + len(rows)
    if rows and next_offset < total:
        payload["next_cursor"] = core.encode_cursor(next_offset)
    return payload


@router.get("/v1/cases/{case_id}")
def get_case(
    case_id: str,
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    row = _case_row(conn, case_id)
    return api_views.case_detail(conn, row)


@router.patch("/v1/cases/{case_id}")
def update_case(
    case_id: str,
    body: CaseUpdateIn,
    identity: Identity = Depends(require_permission("case:assign")),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    fields = body.model_dump(exclude_unset=True)
    try:
        item = case_ops.update_case(
            conn,
            case_id,
            actor=identity.actor_id,
            trace_id=trace_id,
            **fields,
        )
    except case_ops.CaseNotFound as exc:
        raise ApiError(404, "NOT_FOUND", str(exc)) from exc
    except case_ops.CaseOpsError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc
    sync_case_safe(services, conn, case_id)
    return item


@router.post("/v1/cases/{case_id}/comments", status_code=201)
def add_case_comment(
    case_id: str,
    body: CommentIn,
    identity: Identity = Depends(require_permission("case:comment")),
    trace_id: str = Depends(trace_id_dependency),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    try:
        return case_ops.add_comment(
            conn,
            case_id,
            author=identity.actor_id,
            body=body.body,
            trace_id=trace_id,
        )
    except case_ops.CaseNotFound as exc:
        raise ApiError(404, "NOT_FOUND", str(exc)) from exc
    except case_ops.CaseOpsError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


@router.get("/v1/cases/{case_id}/comments")
def get_case_comments(
    case_id: str,
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    try:
        items = case_ops.list_comments(conn, case_id)
    except case_ops.CaseNotFound as exc:
        raise ApiError(404, "NOT_FOUND", str(exc)) from exc
    return {"items": items}


@router.get("/v1/cases/{case_id}/audit")
def get_audit(
    case_id: str,
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    _case_row(conn, case_id)
    rows = conn.execute(
        "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq ASC",
        (case_id,),
    ).fetchall()
    return {
        "items": api_views.audit_items(conn, case_id),
        "chain_valid": core.verify_chain(rows),
    }


@router.get("/v1/cases/{case_id}/audit/verify")
def verify_audit(
    case_id: str,
    identity: Identity = Depends(require_read),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    _case_row(conn, case_id)
    return api_views.audit_verification(conn, case_id)


@router.get("/v1/cases/{case_id}/graph")
def get_graph(
    case_id: str,
    identity: Identity = Depends(require_read),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    row = _case_row(conn, case_id)
    if services.graph.enabled:
        try:
            return services.graph.case_graph(case_id)
        except GraphUnavailable as exc:
            raise ApiError(
                503,
                "GRAPH_UNAVAILABLE",
                "Neo4j graph projection is unavailable",
                {"error": str(exc)},
            ) from exc
    return api_views.case_graph(conn, row)


@router.get("/v1/cases/{case_id}/report")
def get_report(
    case_id: str,
    format: str = "json",
    identity: Identity = Depends(require_read),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
):
    case_id = _parse_uuid(case_id, "case_id")
    if format not in {"json", "markdown"}:
        raise ApiError(400, "VALIDATION_ERROR", "format must be json or markdown")
    row = _case_row(conn, case_id)
    report = api_views.case_report(conn, row)
    if format == "json":
        return report
    markdown = api_views.case_report_markdown(report)
    if services.objects.enabled:
        try:
            services.objects.put_report(case_id, markdown)
        except ObjectStoreUnavailable as exc:
            logger.warning("report object upload failed: %s", exc)
    return PlainTextResponse(markdown, media_type="text/markdown; charset=utf-8")


@router.post("/v1/cases/{case_id}/triage", status_code=202)
def triage_case(
    case_id: str,
    body: TriageIn,
    identity: Identity = Depends(require_triage),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _case_row(conn, case_id)
        if str(row["status"]) != "new":
            conn.execute("ROLLBACK")
            raise ApiError(
                409,
                "CONFLICT",
                f"triage not allowed from status {row['status']}",
            )
        updated = conn.execute(
            "UPDATE cases SET status = 'triaged', updated_at = ?, "
            " state_version = state_version + 1 "
            "WHERE id = ? AND status = 'new'",
            (core.now_iso(), case_id),
        )
        if updated.rowcount != 1:
            conn.execute("ROLLBACK")
            raise ApiError(409, "CONFLICT", "case state changed")
        core.append_audit(
            conn,
            case_id,
            trace_id,
            identity.actor_id,
            "case.status_changed",
            {
                "from": "new",
                "to": "triaged",
                "trigger": "triage",
                "priority": body.priority,
            },
        )
        conn.execute("COMMIT")
    except ApiError:
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    sync_case_safe(services, conn, case_id)
    return core.case_dict(conn, _case_row(conn, case_id))


@router.post("/v1/cases/{case_id}/investigations", status_code=202)
def start_investigation(
    case_id: str,
    body: InvestigationIn,
    background_tasks: BackgroundTasks,
    response: Response,
    identity: Identity = Depends(require_triage),
    trace_id: str = Depends(trace_id_dependency),
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    focus_claim_id = body.focus_claim_id
    if focus_claim_id is not None:
        focus_claim_id = _parse_uuid(focus_claim_id, "focus_claim_id")
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _case_row(conn, case_id)
        if str(row["status"]) != "triaged":
            conn.execute("ROLLBACK")
            raise ApiError(
                409,
                "CONFLICT",
                f"investigation not allowed from status {row['status']}",
            )
        updated = conn.execute(
            "UPDATE cases SET status = 'investigating', updated_at = ?, "
            " state_version = state_version + 1 "
            "WHERE id = ? AND status = 'triaged'",
            (core.now_iso(), case_id),
        )
        if updated.rowcount != 1:
            conn.execute("ROLLBACK")
            raise ApiError(409, "CONFLICT", "case state changed")
        core.append_audit(
            conn,
            case_id,
            trace_id,
            identity.actor_id,
            "case.status_changed",
            {
                "from": "triaged",
                "to": "investigating",
                "trigger": "investigation",
                "focus_claim_id": focus_claim_id,
                "max_steps": body.max_steps,
            },
        )
        conn.execute("COMMIT")
    except ApiError:
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    sync_case_safe(services, conn, case_id)
    job_id = _schedule_investigation(
        settings,
        services,
        background_tasks,
        case_id,
        trace_id,
        identity.actor_id,
    )
    if job_id:
        response.headers["X-Investigation-Job"] = job_id
    return core.case_dict(conn, _case_row(conn, case_id))


@router.post("/v1/cases/{case_id}/investigate")
def investigate_case(
    case_id: str,
    identity: Identity = Depends(require_triage),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    _case_row(conn, case_id)
    try:
        summary = investigator.run_investigation(
            conn, case_id, trace_id, identity.actor_id
        )
    except investigator.InvestigationCaseNotFound as exc:
        raise ApiError(404, "NOT_FOUND", str(exc)) from exc
    except investigator.InvestigationNoAlerts as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc
    except investigator.InvestigatorNotConfigured as exc:
        raise ApiError(
            503, "INVESTIGATOR_NOT_CONFIGURED", str(exc)
        ) from exc
    except investigator.PlatformError as exc:
        raise ApiError(
            502, "PLATFORM_UNAVAILABLE", f"platform unreachable: {exc.detail}"
        ) from exc
    sync_case_safe(services, conn, case_id)
    return {
        "case_id": case_id,
        "trace_id": trace_id,
        "investigation": summary,
    }


@router.post("/v1/cases/{case_id}/claims/{claim_id}/verify")
def verify_claim(
    case_id: str,
    claim_id: str,
    identity: Identity = Depends(require_analyst),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    claim_id = _parse_uuid(claim_id, "claim_id")
    _case_row(conn, case_id)
    claim = conn.execute(
        "SELECT * FROM claims WHERE claim_id = ? AND case_id = ?",
        (claim_id, case_id),
    ).fetchone()
    if claim is None:
        raise ApiError(404, "NOT_FOUND", "claim not found")
    try:
        cev.verify_claim(conn, claim_id, trace_id)
    except ValueError as exc:
        raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc
    updated = conn.execute(
        "SELECT * FROM claims WHERE claim_id = ?", (claim_id,)
    ).fetchone()
    sync_case_safe(services, conn, case_id)
    return api_views.claim_dict(conn, updated)


@router.post("/v1/cases/{case_id}/close")
def close_case(
    case_id: str,
    body: CloseCaseIn,
    identity: Identity = Depends(require_analyst),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = _case_row(conn, case_id)
        status = str(row["status"])
        if status == "closed":
            conn.execute("ROLLBACK")
            raise ApiError(409, "CONFLICT", "case is already closed")
        if status not in CLOSE_ALLOWED_STATUSES:
            conn.execute("ROLLBACK")
            raise ApiError(
                409, "CONFLICT", f"close not allowed from status {status}"
            )
        current = int(row["state_version"])
        if current != body.expected_state_version:
            conn.execute("ROLLBACK")
            raise ApiError(
                409,
                "CONFLICT",
                "state_version mismatch",
                {
                    "expected": body.expected_state_version,
                    "actual": current,
                },
            )
        timestamp = core.now_iso()
        updated = conn.execute(
            "UPDATE cases SET status = 'closed', resolution = ?, closed_at = ?, "
            " updated_at = ?, state_version = state_version + 1 "
            "WHERE id = ? AND state_version = ? AND status != 'closed'",
            (
                body.resolution,
                timestamp,
                timestamp,
                case_id,
                body.expected_state_version,
            ),
        )
        if updated.rowcount != 1:
            conn.execute("ROLLBACK")
            raise ApiError(409, "CONFLICT", "case state changed")
        core.append_audit(
            conn,
            case_id,
            trace_id,
            identity.actor_id,
            "case.closed",
            {
                "resolution": body.resolution,
                "reason": body.reason,
                "previous_state_version": body.expected_state_version,
                "state_version": body.expected_state_version + 1,
            },
        )
        conn.execute("COMMIT")
    except ApiError:
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    sync_case_safe(services, conn, case_id)
    return api_views.case_detail(conn, _case_row(conn, case_id))
