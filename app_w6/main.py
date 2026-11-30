"""FastAPI application entry point for the target stack."""

from __future__ import annotations

import logging
import re
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app_bare import server as core

from . import db
from .config import Settings, load_settings
from .errors import ApiError, error_payload, install_error_handlers
from .metrics import METRICS
from .ratelimit import RateLimiter
from .routers import actions, admin, agent, cases, fp, health
from .services import Services
from .services.graph import GraphUnavailable
from .services.object_store import ObjectStoreUnavailable
from .services.queue import QueueUnavailable

logger = logging.getLogger("soc_agent.w6.main")

WEB_DIR = Path(__file__).resolve().parents[1] / "web"
_TRACE_RE = re.compile(r"[^A-Za-z0-9._:-]")


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def _best_effort(label: str, action: Any) -> None:
    try:
        action()
    except (GraphUnavailable, QueueUnavailable, ObjectStoreUnavailable) as exc:
        logger.warning("%s unavailable during startup: %s", label, exc)
    except Exception as exc:  # pragma: no cover - depends on server
        logger.warning("%s failed during startup: %s", label, exc)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    db.init_db(settings)

    if settings.seed_demo:
        from app_bare.app import seed_demo

        seed_demo(settings.db_target)

    services: Services = app.state.services
    _best_effort("neo4j constraints", services.graph.init_constraints)
    _best_effort("minio buckets", services.objects.ensure_buckets)
    _best_effort("redis consumer group", services.queue.ensure_group)
    try:
        yield
    finally:
        services.close()


def _rate_category(method: str, path: str) -> str | None:
    if method != "POST":
        return None
    if path == "/v1/auth/session":
        return "login"
    if path == "/v1/alerts":
        return "ingest"
    if path.startswith("/v1/cases/") and "/agent/" in path:
        return "agent"
    if path.startswith("/v1/actions/") and path.endswith("/execute"):
        return "execute"
    return None


def _trace_value(request: Request) -> str:
    raw = (
        request.headers.get("X-Trace-Id")
        or request.headers.get("X-Request-Id")
        or ""
    ).strip()
    value = _TRACE_RE.sub("", raw)[:64]
    return value or uuid.uuid4().hex


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or load_settings()
    configure_logging(resolved.log_level)
    app = FastAPI(
        title=resolved.app_name,
        version=resolved.version,
        lifespan=lifespan,
    )
    app.state.settings = resolved
    app.state.services = Services.build(resolved)
    app.state.llm = None
    app.state.rate_limiter = RateLimiter(resolved.rate_limit_per_minute)
    app.state.login_limiter = RateLimiter(
        resolved.rate_limit_login_per_minute
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next: Any) -> Any:
        request.state.trace_id = _trace_value(request)
        started = time.perf_counter()
        category = _rate_category(request.method, request.url.path)
        if category:
            limiter = (
                app.state.login_limiter
                if category == "login"
                else app.state.rate_limiter
            )
            client = request.client.host if request.client else "unknown"
            allowed, retry_after = limiter.allow(f"{category}:{client}")
            if not allowed:
                METRICS.observe_request(
                    request.method,
                    "rate-limit",
                    429,
                    time.perf_counter() - started,
                )
                response = JSONResponse(
                    status_code=429,
                    content=error_payload(
                        request,
                        "RATE_LIMITED",
                        "request rate limit exceeded",
                    ),
                    headers={"Retry-After": str(retry_after)},
                )
                response.headers["X-Trace-Id"] = request.state.trace_id
                return response
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                too_large = int(content_length) > resolved.max_request_body
            except ValueError:
                too_large = False
            if too_large:
                METRICS.observe_request(
                    request.method,
                    "request",
                    413,
                    time.perf_counter() - started,
                )
                return JSONResponse(
                    status_code=413,
                    content=error_payload(
                        request,
                        "PAYLOAD_TOO_LARGE",
                        "request body exceeds the configured limit",
                    ),
                )
        try:
            response = await call_next(request)
        except Exception:
            METRICS.observe_request(
                request.method,
                "unmatched",
                500,
                time.perf_counter() - started,
            )
            raise
        route = request.scope.get("route")
        path = getattr(route, "path", None) or "unmatched"
        METRICS.observe_request(
            request.method,
            path,
            response.status_code,
            time.perf_counter() - started,
        )
        response.headers["X-Trace-Id"] = request.state.trace_id
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Trace-Id"],
    )

    install_error_handlers(app)
    app.include_router(health.router)
    app.include_router(cases.router)
    app.include_router(actions.router)
    app.include_router(fp.router)
    app.include_router(admin.router)
    app.include_router(agent.router)

    @app.api_route(
        "/v1/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        include_in_schema=False,
    )
    def api_not_found(path: str) -> None:
        raise ApiError(404, "NOT_FOUND", "route not found")

    if WEB_DIR.is_dir():
        app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="web")
    else:  # pragma: no cover - deployment always ships web/
        logger.warning("static web directory not found: %s", WEB_DIR)

    return app


app = create_app()


if __name__ == "__main__":  # pragma: no cover - uvicorn entry point
    import uvicorn

    settings = load_settings()
    uvicorn.run(
        "app_w6.main:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level,
    )
