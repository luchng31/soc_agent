"""Liveness and readiness endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Response
from fastapi.responses import PlainTextResponse

from app_bare import server as core

from ..auth import (
    SESSION_COOKIE,
    Identity,
    create_session,
    permissions_for,
    require_identity,
    require_permission,
    resolve_token,
    verify_human_credentials,
)
from ..config import Settings
from ..db import connection, target_label
from ..deps import get_services, get_settings
from ..errors import ApiError
from ..metrics import METRICS
from ..schemas import SessionLoginIn
from ..services import Services
from ..services import opa

router = APIRouter(tags=["health"])


@router.get("/v1/me")
def me(identity: Identity = Depends(require_identity)) -> dict[str, Any]:
    return {
        "actor_id": identity.actor_id,
        "role": identity.role,
        "source": identity.source,
        "permissions": sorted(permissions_for(identity.role)),
    }


@router.post("/v1/auth/session")
def create_auth_session(
    payload: SessionLoginIn,
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if settings.auth_mode == "password":
        if not settings.human_username or not settings.human_password_hash:
            raise ApiError(503, "LOGIN_NOT_CONFIGURED", "human login is not configured")
        if not payload.username or not payload.password:
            raise ApiError(401, "UNAUTHORIZED", "invalid username or password")
        identity = verify_human_credentials(
            settings, payload.username, payload.password
        )
        if identity is None:
            raise ApiError(401, "UNAUTHORIZED", "invalid username or password")
    else:
        token = (payload.token or "").strip()
        identity = resolve_token(settings, token) if token else None
        if identity is None:
            raise ApiError(401, "UNAUTHORIZED", "invalid access token")
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(
        SESSION_COOKIE,
        create_session(settings, identity),
        max_age=max(int(settings.session_ttl_seconds), 60),
        httponly=True,
        samesite="lax",
        secure=settings.session_cookie_secure,
        path="/",
    )
    return {
        "actor_id": identity.actor_id,
        "role": identity.role,
        "source": identity.source,
    }


@router.delete("/v1/auth/session")
def delete_auth_session(response: Response) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/v1/auth/config")
def auth_config(settings: Settings = Depends(get_settings)) -> dict[str, Any]:
    return {
        "mode": settings.auth_mode,
        "password_login": bool(
            settings.auth_mode == "password" and settings.human_username
        ),
        "session_cookie": SESSION_COOKIE,
        "session_ttl_seconds": settings.session_ttl_seconds,
        "oidc": (
            {
                "issuer": settings.oidc_issuer,
                "client_id": settings.oidc_client_id,
                "audience": settings.oidc_audience,
                "role_claim": settings.oidc_role_claim,
            }
            if settings.oidc_enabled
            else None
        ),
    }


@router.get("/metrics")
def metrics_endpoint(
    identity: Identity = Depends(require_permission("metrics:read")),
) -> PlainTextResponse:
    return PlainTextResponse(
        METRICS.render(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@router.get("/healthz")
def healthz(
    response: Response,
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    try:
        with connection(settings) as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception as exc:
        response.status_code = 503
        return {
            "status": "error",
            "version": settings.version,
            "time": core.now_iso(),
            "db": "error",
            "error": str(exc),
        }
    return {
        "status": "ok",
        "version": settings.version,
        "time": core.now_iso(),
        "db": "ok",
        "db_backend": target_label(settings),
    }


@router.get("/readyz")
def readyz(
    response: Response,
    settings: Settings = Depends(get_settings),
    services: Services = Depends(get_services),
) -> dict[str, Any]:
    checks: dict[str, Any] = {}
    try:
        with connection(settings) as conn:
            conn.execute("SELECT 1").fetchone()
        checks["database"] = {"status": "ok", "backend": target_label(settings)}
    except Exception as exc:
        checks["database"] = {"status": "error", "error": str(exc)}

    checks["neo4j"] = services.graph.health()
    checks["redis"] = services.queue.health()
    checks["minio"] = services.objects.health()
    checks["opa"] = opa.health(settings)

    required = ["database"]
    if settings.neo4j_enabled:
        required.append("neo4j")
    if settings.redis_enabled:
        required.append("redis")
    if settings.minio_enabled:
        required.append("minio")
    if settings.opa_enabled:
        required.append("opa")

    failed = [
        name
        for name in required
        if str(checks.get(name, {}).get("status")) != "ok"
    ]
    if failed:
        response.status_code = 503
        return {
            "status": "degraded",
            "version": settings.version,
            "time": core.now_iso(),
            "checks": checks,
            "failed": failed,
        }
    return {
        "status": "ok",
        "version": settings.version,
        "time": core.now_iso(),
        "checks": checks,
    }
