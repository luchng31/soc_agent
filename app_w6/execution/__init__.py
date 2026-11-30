"""Execution actuator extension points.

``actions.execute_action`` still owns policy, approval and audit.  An actuator
only performs the external side effect (WAF block, EDR isolate, AD disable,
ticket, notification) and returns a normalized result.  The default actuator is
simulated; the HTTP gateway adapter is the reference for a lab V0/WAF gateway.
"""

from .base import (
    ActuationRequest,
    ActuationResult,
    Actuator,
    ActuatorRegistry,
    ExecutionConfigError,
    ExecutionError,
    SimulatedActuator,
)
from .factory import build_actuator
from .http_gateway import HttpGatewayActuator

__all__ = [
    "ActuationRequest",
    "ActuationResult",
    "Actuator",
    "ActuatorRegistry",
    "ExecutionConfigError",
    "ExecutionError",
    "HttpGatewayActuator",
    "SimulatedActuator",
    "build_actuator",
]
