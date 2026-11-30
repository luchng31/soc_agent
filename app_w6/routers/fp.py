"""False-positive registry routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from app_bare import fp_registry
from app_bare import server as core

from ..auth import Identity, require_analyst, require_approver
from ..deps import (
    get_db,
    get_services,
    trace_id as trace_id_dependency,
)
from ..errors import ApiError
from ..jobs import sync_case_safe
from ..schemas import FpRevokeIn
from ..services import Services

router = APIRouter(tags=["false-positive"])


def _parse_uuid(value: str, field: str) -> str:
    try:
        return core.parse_uuid(value, field)
    except core.ValidationError as exc:
        raise ApiError(400, "VALIDATION_ERROR", str(exc)) from exc


@router.post("/v1/cases/{case_id}/fp-check")
def fp_check(
    case_id: str,
    identity: Identity = Depends(require_analyst),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    case_id = _parse_uuid(case_id, "case_id")
    try:
        result = fp_registry.check_case(conn, case_id, trace_id)
    except fp_registry.FPRegistryError as exc:
        if "case not found" in str(exc):
            raise ApiError(404, "NOT_FOUND", str(exc)) from exc
        raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc
    sync_case_safe(services, conn, case_id)
    return result


@router.post("/v1/fp/{verdict_id}/revoke")
def revoke_verdict(
    verdict_id: str,
    payload: FpRevokeIn,
    identity: Identity = Depends(require_approver),
    trace_id: str = Depends(trace_id_dependency),
    services: Services = Depends(get_services),
    conn: Any = Depends(get_db),
) -> dict[str, Any]:
    verdict_id = _parse_uuid(verdict_id, "verdict_id")
    try:
        verdict = fp_registry.revoke(
            conn,
            verdict_id,
            approver=identity.actor_id,
            reason=payload.reason,
            trace_id=trace_id,
        )
    except fp_registry.FPVerdictNotFound as exc:
        raise ApiError(404, "NOT_FOUND", str(exc)) from exc
    except fp_registry.FPRegistryError as exc:
        raise ApiError(422, "UNPROCESSABLE", str(exc)) from exc
    case_id = str(verdict.get("case_id") or "")
    if case_id:
        sync_case_safe(services, conn, case_id)
    return {"verdict": verdict}
