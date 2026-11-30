"""Redis Streams queue for asynchronous investigations.

The API only enqueues a case id after the triage transaction commits.  The
worker owns the long-running LogHub query, so an HTTP request never blocks on
the investigator.  The stream is deliberately small and explicit; a production
deployment can swap this for Celery/RQ without changing the API contract.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from ..config import Settings


class QueueUnavailable(RuntimeError):
    pass


def _now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


class InvestigationQueue:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: Any = None

    @property
    def enabled(self) -> bool:
        return self.settings.redis_enabled

    def connect(self) -> Any:
        if not self.enabled:
            return None
        if self._client is not None:
            return self._client
        try:
            import redis
        except ImportError as exc:  # pragma: no cover - depends on image
            raise QueueUnavailable("redis client is not installed") from exc
        try:
            self._client = redis.Redis.from_url(
                self.settings.redis_url, decode_responses=True
            )
            self._client.ping()
        except Exception as exc:  # pragma: no cover - depends on server
            self._client = None
            raise QueueUnavailable(str(exc)) from exc
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def ensure_group(self) -> None:
        client = self.connect()
        if client is None:
            return
        try:
            client.xgroup_create(
                self.settings.queue_stream,
                self.settings.queue_group,
                id="0",
                mkstream=True,
            )
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise QueueUnavailable(str(exc)) from exc

    def job_lock_key(self, fields: dict[str, str]) -> str:
        case_id = fields.get("case_id", "")
        kind = fields.get("kind", "investigation")
        node = fields.get("node", "")
        return f"soc:job-lock:{case_id}:{kind}:{node}"

    def acquire_job_lock(self, fields: dict[str, str]) -> bool:
        """Claim a job; at-least-once delivery makes duplicates possible."""
        client = self.connect()
        if client is None:
            return True
        ttl = max(int(self.settings.queue_reclaim_idle_ms / 1000), 60)
        try:
            claimed = client.set(
                self.job_lock_key(fields),
                self.settings.queue_consumer,
                nx=True,
                ex=ttl,
            )
        except Exception as exc:  # pragma: no cover - depends on server
            raise QueueUnavailable(str(exc)) from exc
        return bool(claimed)

    def release_job_lock(self, fields: dict[str, str]) -> None:
        client = self.connect()
        if client is None:
            return
        try:
            client.delete(self.job_lock_key(fields))
        except Exception as exc:  # pragma: no cover - depends on server
            raise QueueUnavailable(str(exc)) from exc

    def enqueue(
        self,
        case_id: str,
        trace_id: str,
        actor: str,
        kind: str = "investigation",
        node: str | None = None,
    ) -> str:
        client = self.connect()
        if client is None:
            raise QueueUnavailable("redis queue is disabled")
        fields = {
            "case_id": case_id,
            "trace_id": trace_id,
            "actor": actor,
            "kind": kind,
            "enqueued_at": _now(),
        }
        if node:
            fields["node"] = node
        try:
            message_id = client.xadd(
                self.settings.queue_stream,
                fields,
            )
        except Exception as exc:  # pragma: no cover - depends on server
            raise QueueUnavailable(str(exc)) from exc
        return str(message_id)

    def _reclaim_one(self, client: Any) -> dict[str, Any] | None:
        """Reclaim one stale pending message from a dead consumer."""
        try:
            response = client.xautoclaim(
                self.settings.queue_stream,
                self.settings.queue_group,
                self.settings.queue_consumer,
                min_idle_time=self.settings.queue_reclaim_idle_ms,
                start_id="0-0",
                count=1,
            )
        except Exception as exc:
            # Older Redis/fakeredis may not implement XAUTOCLAIM.  The
            # normal consumer-group read remains available.
            if "unknown command" in str(exc).lower():
                return None
            raise QueueUnavailable(str(exc)) from exc
        if not response:
            return None
        messages = response[1] if len(response) > 1 else []
        if not messages:
            return None
        message_id, fields = messages[0]
        return {"id": str(message_id), "fields": dict(fields), "reclaimed": True}

    def read(self, block_ms: int = 5000) -> dict[str, Any] | None:
        client = self.connect()
        if client is None:
            return None
        reclaimed = self._reclaim_one(client)
        if reclaimed is not None:
            return reclaimed
        try:
            response = client.xreadgroup(
                self.settings.queue_group,
                self.settings.queue_consumer,
                {self.settings.queue_stream: ">"},
                count=1,
                block=block_ms,
            )
        except Exception as exc:  # pragma: no cover - depends on server
            raise QueueUnavailable(str(exc)) from exc
        if not response:
            return None
        for _stream, messages in response:
            if not messages:
                continue
            message_id, fields = messages[0]
            return {"id": str(message_id), "fields": dict(fields)}
        return None

    def ack(self, message_id: str) -> None:
        client = self.connect()
        if client is None:
            return
        client.xack(
            self.settings.queue_stream,
            self.settings.queue_group,
            message_id,
        )

    def fail(
        self, message_id: str, fields: dict[str, str], error: str
    ) -> str:
        """Retry a failed job or move it to the DLQ after the attempt limit."""
        client = self.connect()
        if client is None:
            raise QueueUnavailable("redis queue is disabled")
        try:
            attempt = int(fields.get("attempt", "0") or "0") + 1
        except (TypeError, ValueError):
            attempt = 1
        target = (
            self.settings.queue_stream
            if attempt < max(self.settings.queue_max_attempts, 1)
            else self.settings.queue_dlq_stream
        )
        payload = dict(fields)
        payload["attempt"] = str(attempt)
        payload["last_error"] = str(error)[:500]
        try:
            client.xadd(target, payload)
        except Exception as exc:  # pragma: no cover - depends on server
            raise QueueUnavailable(str(exc)) from exc
        self.ack(message_id)
        return target

    def dead_letter(
        self, message_id: str, fields: dict[str, str], reason: str
    ) -> None:
        client = self.connect()
        if client is None:
            raise QueueUnavailable("redis queue is disabled")
        payload = dict(fields)
        payload["last_error"] = str(reason)[:500]
        try:
            client.xadd(self.settings.queue_dlq_stream, payload)
        except Exception as exc:  # pragma: no cover - depends on server
            raise QueueUnavailable(str(exc)) from exc
        self.ack(message_id)

    def heartbeat(self) -> None:
        client = self.connect()
        if client is None:
            return
        client.set(
            self.settings.worker_heartbeat_key,
            _now(),
            ex=self.settings.worker_heartbeat_ttl,
        )

    def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"status": "disabled"}
        try:
            client = self.connect()
            client.ping()
            depth = int(client.xlen(self.settings.queue_stream))
            dlq_depth = int(client.xlen(self.settings.queue_dlq_stream))
            heartbeat = client.get(self.settings.worker_heartbeat_key)
            pending = client.xpending(
                self.settings.queue_stream, self.settings.queue_group
            )
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {
            "status": "ok",
            "stream_depth": depth,
            "dlq_depth": dlq_depth,
            "pending": pending,
            "worker_heartbeat": heartbeat,
        }

    def status(self) -> dict[str, Any]:
        client = self.connect()
        if client is None:
            return {"enabled": False}
        return {
            "enabled": True,
            "stream": self.settings.queue_stream,
            "group": self.settings.queue_group,
            "depth": int(client.xlen(self.settings.queue_stream)),
            "dlq_stream": self.settings.queue_dlq_stream,
            "dlq_depth": int(client.xlen(self.settings.queue_dlq_stream)),
        }


def decode_message(fields: dict[str, str]) -> dict[str, str]:
    """Keep a single place for stream field decoding."""
    return {str(key): str(value) for key, value in fields.items()}


def message_json(fields: dict[str, str]) -> str:
    return json.dumps(fields, ensure_ascii=False, sort_keys=True)
