"""MinIO object storage for raw alert payloads and generated reports.

The PostgreSQL rows keep the canonical metadata; MinIO stores the immutable
raw object.  A MinIO outage must not block alert ingestion, so callers treat
upload failures as warnings and keep the original ``raw_ref``.
"""

from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from typing import Any

from ..config import Settings


class ObjectStoreUnavailable(RuntimeError):
    pass


def _now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


class ObjectStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: Any = None

    @property
    def enabled(self) -> bool:
        return self.settings.minio_enabled

    def connect(self) -> Any:
        if not self.enabled:
            return None
        if self._client is not None:
            return self._client
        try:
            from minio import Minio
        except ImportError as exc:  # pragma: no cover - depends on image
            raise ObjectStoreUnavailable("minio client is not installed") from exc
        try:
            self._client = Minio(
                self.settings.minio_endpoint,
                access_key=self.settings.minio_access_key,
                secret_key=self.settings.minio_secret_key,
                secure=self.settings.minio_secure,
            )
        except Exception as exc:  # pragma: no cover - depends on server
            raise ObjectStoreUnavailable(str(exc)) from exc
        return self._client

    def close(self) -> None:
        self._client = None

    def ensure_buckets(self) -> None:
        client = self.connect()
        if client is None:
            return
        for bucket in (self.settings.minio_bucket, self.settings.minio_report_bucket):
            try:
                if not client.bucket_exists(bucket):
                    client.make_bucket(bucket)
            except Exception as exc:  # pragma: no cover - depends on server
                if "BucketAlreadyOwnedByYou" not in str(exc) and "BucketAlreadyExists" not in str(exc):
                    raise ObjectStoreUnavailable(str(exc)) from exc

    def put_bytes(self, bucket: str, key: str, data: bytes, content_type: str) -> str:
        client = self.connect()
        if client is None:
            raise ObjectStoreUnavailable("minio is disabled")
        try:
            client.put_object(
                bucket,
                key,
                io.BytesIO(data),
                length=len(data),
                content_type=content_type,
            )
        except Exception as exc:  # pragma: no cover - depends on server
            raise ObjectStoreUnavailable(str(exc)) from exc
        return f"s3://{bucket}/{key}"

    def put_alert_raw(
        self, case_id: str, alert_id: str, payload: dict[str, Any]
    ) -> str:
        key = f"alerts/{case_id}/{alert_id}.json"
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return self.put_bytes(
            self.settings.minio_bucket, key, data, "application/json"
        )

    def put_report(self, case_id: str, markdown: str) -> str:
        stamp = _now().replace(":", "").replace("-", "")
        key = f"reports/{case_id}/{stamp}.md"
        return self.put_bytes(
            self.settings.minio_report_bucket,
            key,
            markdown.encode("utf-8"),
            "text/markdown; charset=utf-8",
        )

    def delete_prefix(self, bucket: str, prefix: str) -> int:
        client = self.connect()
        if client is None:
            return 0
        removed = 0
        try:
            for item in client.list_objects(bucket, prefix=prefix, recursive=True):
                client.remove_object(bucket, item.object_name)
                removed += 1
        except Exception as exc:  # pragma: no cover - depends on server
            raise ObjectStoreUnavailable(str(exc)) from exc
        return removed

    def presigned_get(self, bucket: str, key: str, expires_seconds: int = 900) -> str:
        client = self.connect()
        if client is None:
            raise ObjectStoreUnavailable("minio is disabled")
        try:
            return client.presigned_get_object(bucket, key, expires=expires_seconds)
        except Exception as exc:  # pragma: no cover - depends on server
            raise ObjectStoreUnavailable(str(exc)) from exc

    def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"status": "disabled"}
        try:
            client = self.connect()
            buckets = [bucket.name for bucket in client.list_buckets()]
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok", "buckets": buckets}
