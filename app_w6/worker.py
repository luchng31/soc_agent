"""Redis Streams investigation worker."""

from __future__ import annotations

import logging
import signal
import sys
import time
from collections.abc import Callable
from types import FrameType

from . import db
from .config import load_settings
from .jobs import run_agent_job, run_investigation_job
from .services import Services
from .services.graph import GraphUnavailable
from .services.object_store import ObjectStoreUnavailable
from .services.queue import QueueUnavailable, decode_message

logger = logging.getLogger("soc_agent.w6.worker")


class _Stopper:
    def __init__(self) -> None:
        self.running = True

    def stop(self, signum: int, frame: FrameType | None) -> None:
        logger.info("received signal %s, stopping worker", signum)
        self.running = False


def _best_effort(label: str, action: Callable[[], None]) -> None:
    try:
        action()
    except (GraphUnavailable, QueueUnavailable, ObjectStoreUnavailable) as exc:
        logger.warning("%s unavailable: %s", label, exc)
    except Exception as exc:  # pragma: no cover - depends on server
        logger.warning("%s failed: %s", label, exc)


def main() -> int:
    settings = load_settings()
    logging.basicConfig(
        level=getattr(logging, settings.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    db.configure(settings)
    services = Services.build(settings)
    if not services.queue.enabled:
        logger.error("SOC_REDIS_ENABLED is false; investigation worker cannot start")
        return 2

    stopper = _Stopper()
    signal.signal(signal.SIGTERM, stopper.stop)
    signal.signal(signal.SIGINT, stopper.stop)

    _best_effort("neo4j constraints", services.graph.init_constraints)
    _best_effort("minio buckets", services.objects.ensure_buckets)
    _best_effort("redis consumer group", services.queue.ensure_group)

    logger.info(
        "worker started stream=%s group=%s consumer=%s",
        settings.queue_stream,
        settings.queue_group,
        settings.queue_consumer,
    )
    try:
        while stopper.running:
            try:
                services.queue.heartbeat()
                message = services.queue.read(block_ms=5000)
            except QueueUnavailable as exc:
                logger.warning("redis unavailable: %s", exc)
                time.sleep(2)
                continue
            if message is None:
                continue
            fields = decode_message(message["fields"])
            case_id = fields.get("case_id", "")
            trace_id = fields.get("trace_id", "")
            actor = fields.get("actor", "worker")
            kind = fields.get("kind", "investigation")
            node = fields.get("node", "triage")
            if not case_id:
                logger.error("moving malformed message id=%s to DLQ", message["id"])
                try:
                    services.queue.dead_letter(
                        message["id"], fields, "missing case_id"
                    )
                except QueueUnavailable as exc:
                    logger.warning(
                        "dead-letter failed id=%s: %s", message["id"], exc
                    )
                continue
            logger.info(
                "job id=%s kind=%s node=%s case=%s trace=%s",
                message["id"],
                kind,
                node,
                case_id,
                trace_id,
            )
            try:
                claimed = services.queue.acquire_job_lock(fields)
            except QueueUnavailable as exc:
                logger.warning("job lock unavailable id=%s: %s", message["id"], exc)
                claimed = True
            if not claimed:
                logger.info(
                    "job id=%s already claimed, acking duplicate", message["id"]
                )
                try:
                    services.queue.ack(message["id"])
                except QueueUnavailable as exc:
                    logger.warning("ack failed id=%s: %s", message["id"], exc)
                continue
            try:
                if kind == "agent":
                    run_agent_job(
                        settings, services, case_id, trace_id, actor, node
                    )
                else:
                    run_investigation_job(
                        settings, services, case_id, trace_id, actor
                    )
            except Exception as exc:  # pragma: no cover - job already records failure
                logger.exception("job crashed case=%s", case_id)
                try:
                    target = services.queue.fail(
                        message["id"], fields, f"{type(exc).__name__}: {exc}"
                    )
                    logger.warning(
                        "job id=%s moved to %s", message["id"], target
                    )
                except QueueUnavailable as queue_exc:
                    logger.warning(
                        "retry/dead-letter failed id=%s: %s",
                        message["id"],
                        queue_exc,
                    )
            else:
                try:
                    services.queue.ack(message["id"])
                except QueueUnavailable as exc:
                    logger.warning("ack failed id=%s: %s", message["id"], exc)
            finally:
                try:
                    services.queue.release_job_lock(fields)
                except QueueUnavailable as exc:
                    logger.warning(
                        "job lock release failed id=%s: %s", message["id"], exc
                    )
    finally:
        services.close()
        logger.info("worker stopped")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
