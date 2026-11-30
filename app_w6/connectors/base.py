"""Connector protocol and normalized alert contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Protocol, runtime_checkable


class ConnectorError(RuntimeError):
    pass


class ConnectorConfigError(ConnectorError):
    pass


class ConnectorUnavailable(ConnectorError):
    pass


@dataclass(frozen=True)
class NormalizedAlert:
    alert_id: str
    source: str
    source_type: str
    title: str
    observed_at: str
    dedup_key: str
    raw_ref: str
    severity: str = "medium"
    description: str | None = None
    rule_id: str | None = None
    entities: tuple[dict[str, Any], ...] = ()
    labels: dict[str, str] = field(default_factory=dict)
    taint: str = "untrusted"

    @classmethod
    def from_alert(cls, alert: Mapping[str, Any]) -> "NormalizedAlert":
        return cls(
            alert_id=str(alert["alert_id"]),
            source=str(alert["source"]),
            source_type=str(alert["source_type"]),
            title=str(alert["title"]),
            observed_at=str(alert["observed_at"]),
            dedup_key=str(alert["dedup_key"]),
            raw_ref=str(alert["raw_ref"]),
            severity=str(alert.get("severity") or "medium"),
            description=(
                str(alert["description"])
                if alert.get("description") is not None
                else None
            ),
            rule_id=(
                str(alert["rule_id"]) if alert.get("rule_id") is not None else None
            ),
            entities=tuple(dict(item) for item in alert.get("entities") or ()),
            labels={
                str(key): str(value)
                for key, value in (alert.get("labels") or {}).items()
            },
            taint=str(alert.get("taint") or "untrusted"),
        )

    def to_payload(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "source": self.source,
            "source_type": self.source_type,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "observed_at": self.observed_at,
            "entities": [dict(item) for item in self.entities],
            "raw_ref": self.raw_ref,
            "dedup_key": self.dedup_key,
            "labels": dict(self.labels),
            "taint": self.taint,
        }


@runtime_checkable
class Connector(Protocol):
    name: str
    source_type: str

    def pull(
        self, *, since: datetime | None = None, limit: int = 100
    ) -> list[NormalizedAlert]:
        """Return a bounded batch; push-only connectors return an empty list."""
        ...

    def parse(self, raw: Mapping[str, Any]) -> NormalizedAlert:
        """Translate one vendor payload into the core alert contract."""
        ...

    def health(self) -> dict[str, Any]:
        """Return a small JSON-safe health snapshot."""
        ...


class ConnectorRegistry:
    def __init__(self) -> None:
        self._connectors: dict[str, Connector] = {}

    def register(self, connector: Connector) -> None:
        name = str(connector.name).strip()
        if not name:
            raise ConnectorConfigError("connector name is required")
        if name in self._connectors:
            raise ConnectorConfigError(f"connector already registered: {name}")
        self._connectors[name] = connector

    def get(self, name: str) -> Connector:
        connector = self._connectors.get(name)
        if connector is None:
            raise ConnectorConfigError(f"unknown connector: {name}")
        return connector

    def names(self) -> list[str]:
        return sorted(self._connectors)

    def health(self) -> dict[str, Any]:
        return {
            name: self._connectors[name].health() for name in self.names()
        }
