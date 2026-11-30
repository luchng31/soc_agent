"""Vendor connector extension points.

The API already accepts normalized alerts at ``POST /v1/alerts``.  Connectors
translate a vendor payload (WAF, EDR, AD, cloud, email, ...) into the same
``NormalizedAlert`` contract and can optionally pull batches from a vendor API.
Implementations live outside this package so lab-specific auth, pagination and
field mappings stay out of the core.
"""

from .base import (
    Connector,
    ConnectorConfigError,
    ConnectorError,
    ConnectorRegistry,
    ConnectorUnavailable,
    NormalizedAlert,
)
from .webhook import WebhookConnector, build_default_registry

__all__ = [
    "Connector",
    "ConnectorConfigError",
    "ConnectorError",
    "ConnectorRegistry",
    "ConnectorUnavailable",
    "NormalizedAlert",
    "WebhookConnector",
    "build_default_registry",
]
