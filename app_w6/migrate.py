"""One-shot database and infrastructure migration for the target stack."""

from __future__ import annotations

import logging
import sys
import time
from collections.abc import Callable
from typing import Any

from . import db
from .config import load_settings
from .services import Services

logger = logging.getLogger("soc_agent.w6.migrate")


def _retry(label: str, action: Callable[[], Any], attempts: int = 30) -> Any:
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            result = action()
            if attempt > 1:
                logger.info("%s ready after %s attempts", label, attempt)
            return result
        except Exception as exc:  # pragma: no cover - depends on server
            last = exc
            logger.warning(
                "%s not ready (attempt %s/%s): %s", label, attempt, attempts, exc
            )
            if attempt < attempts:
                time.sleep(2)
    raise RuntimeError(f"{label} did not become ready: {last}") from last


def main() -> int:
    settings = load_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    db.configure(settings)
    _retry("database", lambda: db.init_db(settings))
    from .agent.checkpoint import setup_checkpointer

    try:
        if setup_checkpointer(settings):
            logger.info("agent checkpoint schema ready")
    except Exception as exc:
        logger.warning("agent checkpoint schema setup failed: %s", exc)
    services = Services.build(settings)
    try:
        _retry("neo4j constraints", services.graph.init_constraints)
        _retry("minio buckets", services.objects.ensure_buckets)
        _retry("redis consumer group", services.queue.ensure_group)
        if settings.seed_demo:
            from app_bare.app import seed_demo

            seed_demo(settings.db_target)
            logger.info("demo scenario seeded")
    finally:
        services.close()
    print(f"Migration complete: db={db.target_label(settings)}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
