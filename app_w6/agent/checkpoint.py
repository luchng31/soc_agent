"""Postgres checkpointer wiring for the multi-agent graph.

The business database remains the source of truth.  Checkpoints are a
disposable recovery projection: SQLite runs without one, PostgreSQL runs with a
``PostgresSaver`` in its own schema, and a stale checkpoint is never allowed to
resume over a newer ``cases.state_version``.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from ..config import Settings

logger = logging.getLogger("soc_agent.w6.agent.checkpoint")

_SETUP_DONE: set[str] = set()
_SETUP_LOCK = threading.Lock()


class CheckpointConflict(RuntimeError):
    pass


def checkpoint_target(settings: Settings) -> str | None:
    url = (settings.db_url or "").strip()
    if url.lower().startswith(("postgresql://", "postgres://")):
        return url
    return None


def _ensure_setup(target: str, saver: Any) -> None:
    with _SETUP_LOCK:
        if target in _SETUP_DONE:
            return
    saver.setup()
    with _SETUP_LOCK:
        _SETUP_DONE.add(target)


@contextmanager
def open_checkpointer(settings: Settings) -> Iterator[Any | None]:
    target = checkpoint_target(settings)
    if target is None:
        yield None
        return

    from langgraph.checkpoint.postgres import PostgresSaver

    with PostgresSaver.from_conn_string(target) as saver:
        _ensure_setup(target, saver)
        yield saver


def setup_checkpointer(settings: Settings) -> bool:
    target = checkpoint_target(settings)
    if target is None:
        return False
    with open_checkpointer(settings) as saver:
        return saver is not None


def verify_resume_version(
    checkpoint_values: Mapping[str, Any] | None,
    current_state_version: int,
) -> None:
    saved = (checkpoint_values or {}).get("state_version")
    if saved is None:
        return
    if int(saved) != int(current_state_version):
        raise CheckpointConflict(
            "checkpoint state_version "
            f"{saved} != case state_version {current_state_version}"
        )
