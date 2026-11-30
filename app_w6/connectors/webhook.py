"""Reference push connector for already-normalized webhook alerts."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from app_bare import server as core

from .base import (
    ConnectorConfigError,
    ConnectorRegistry,
    NormalizedAlert,
)


class WebhookConnector:
    name = "webhook"
    source_type = "alert"

    def pull(
        self, *, since: datetime | None = None, limit: int = 100
    ) -> list[NormalizedAlert]:
        return []

    def parse(self, raw: Mapping[str, Any]) -> NormalizedAlert:
        try:
            alert = core.validate_alert(dict(raw))
        except core.ValidationError as exc:
            raise ConnectorConfigError(str(exc)) from exc
        return NormalizedAlert.from_alert(alert)

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "mode": "push", "source_type": self.source_type}


def build_default_registry() -> ConnectorRegistry:
    registry = ConnectorRegistry()
    registry.register(WebhookConnector())
    return registry
