"""Build the configured actuator without importing vendor SDKs."""

from __future__ import annotations

from ..config import Settings
from .base import Actuator, ExecutionConfigError, SimulatedActuator
from .http_gateway import HttpGatewayActuator


def build_actuator(settings: Settings) -> Actuator:
    mode = (settings.execution_mode or "simulated").strip().lower()
    if mode == "simulated":
        return SimulatedActuator()
    if mode == "gateway":
        if not settings.execution_gateway_url:
            raise ExecutionConfigError(
                "SOC_EXECUTION_GATEWAY_URL is required when "
                "SOC_EXECUTION_MODE=gateway"
            )
        return HttpGatewayActuator(
            settings.execution_gateway_url,
            token=settings.execution_gateway_token,
            hmac_secret=settings.execution_gateway_hmac_secret,
            timeout=settings.execution_gateway_timeout,
        )
    raise ExecutionConfigError(f"unknown SOC_EXECUTION_MODE: {mode}")
