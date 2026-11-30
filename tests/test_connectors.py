"""Connector contract tests."""

from __future__ import annotations

import unittest
import uuid

from app_w6.connectors import (
    ConnectorConfigError,
    ConnectorRegistry,
    WebhookConnector,
    build_default_registry,
)


def _payload() -> dict:
    return {
        "alert_id": str(uuid.uuid4()),
        "source": "waf-lab",
        "source_type": "waf",
        "rule_id": "942100",
        "title": "SQL injection attempt",
        "description": "UNION SELECT blocked",
        "severity": "high",
        "observed_at": "2026-11-13T08:00:00Z",
        "entities": [{"type": "ip", "value": "203.0.113.10", "role": "source"}],
        "raw_ref": "waf://event/1",
        "dedup_key": "waf:1",
        "labels": {"site": "lab"},
        "taint": "untrusted",
    }


class WebhookConnectorTest(unittest.TestCase):
    def test_parse_normalizes_to_alert_contract(self) -> None:
        connector = WebhookConnector()
        alert = connector.parse(_payload())
        self.assertEqual(alert.source_type, "waf")
        self.assertEqual(alert.entities[0]["value"], "203.0.113.10")
        payload = alert.to_payload()
        self.assertEqual(payload["dedup_key"], "waf:1")
        self.assertEqual(payload["labels"], {"site": "lab"})

    def test_invalid_payload_is_a_config_error(self) -> None:
        connector = WebhookConnector()
        with self.assertRaises(ConnectorConfigError):
            connector.parse({"title": "missing fields"})

    def test_registry_contract(self) -> None:
        registry = build_default_registry()
        self.assertEqual(registry.names(), ["webhook"])
        self.assertIsInstance(registry.get("webhook"), WebhookConnector)
        self.assertEqual(registry.health()["webhook"]["status"], "ok")
        with self.assertRaises(ConnectorConfigError):
            registry.get("missing")

    def test_duplicate_registration_is_rejected(self) -> None:
        registry = ConnectorRegistry()
        registry.register(WebhookConnector())
        with self.assertRaises(ConnectorConfigError):
            registry.register(WebhookConnector())


if __name__ == "__main__":
    unittest.main()
