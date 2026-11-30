"""FastAPI dependencies shared by target-stack routers."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from fastapi import Depends, Request

from .config import Settings
from .db import connection
from .services import Services


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_services(request: Request) -> Services:
    return request.app.state.services


def get_db(settings: Settings = Depends(get_settings)) -> Iterator[Any]:
    with connection(settings) as conn:
        yield conn


def trace_id(request: Request) -> str:
    return str(getattr(request.state, "trace_id", ""))


def idempotency_key(
    request: Request,
    header: str | None = None,
    body_value: str | None = None,
) -> str:
    from .errors import ApiError

    value = (
        (header or "").strip()
        or (request.headers.get("Idempotency-Key") or "").strip()
        or (request.headers.get("X-Idempotency-Key") or "").strip()
        or (body_value or "").strip()
    )
    if not (8 <= len(value) <= 128):
        raise ApiError(
            400,
            "VALIDATION_ERROR",
            "Idempotency-Key must be 8..128 characters",
        )
    return value
