"""Database wiring for the target-stack API.

All domain code still lives in ``app_bare`` and uses its narrow DB-API facade.
The target stack only selects the target once at startup and hands out short-lived
connections per request.  PostgreSQL is used when ``SOC_DB_URL`` starts with
``postgresql://``/``postgres://``; otherwise the SQLite research mirror is
used, which keeps local contract tests dependency-free.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from app_bare import db as db_backend
from app_bare import server as core

from .config import Settings


def configure(settings: Settings) -> None:
    """Point the shared ``app_bare`` module at the configured database."""

    core.DB_PATH = settings.db_target


def init_db(settings: Settings) -> None:
    configure(settings)
    core.init_full_db(settings.db_target)


@contextmanager
def connection(settings: Settings) -> Iterator[Any]:
    configure(settings)
    conn = core.connect()
    try:
        yield conn
    finally:
        conn.close()


def get_db(settings: Settings) -> Iterator[Any]:
    """FastAPI dependency-compatible generator."""

    with connection(settings) as conn:
        yield conn


def target_label(settings: Settings) -> str:
    target = settings.db_target
    if db_backend.is_postgres_target(target):
        return "postgresql"
    return "sqlite"
