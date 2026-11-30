"""Pydantic request models for the target-stack OpenAPI surface.

The models make the published contract self-documenting.  Domain validation is
still performed by ``app_bare.server.validate_alert`` and the action/fp
modules, so local bare-metal semantics remain the single source of truth.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EntityIn(StrictModel):
    type: str
    value: str
    role: str | None = None


class AlertIn(StrictModel):
    alert_id: str
    source: str
    source_type: str
    rule_id: str | None = None
    title: str
    description: str | None = None
    severity: str
    observed_at: str
    entities: list[EntityIn] = Field(min_length=1)
    raw_ref: str
    dedup_key: str
    labels: dict[str, str] = Field(default_factory=dict)
    taint: str = "untrusted"


class TriageIn(StrictModel):
    priority: Literal["low", "normal", "high", "urgent"] | None = None


class InvestigationIn(StrictModel):
    focus_claim_id: str | None = None
    max_steps: int = Field(default=12, ge=1, le=12)


class TargetIn(StrictModel):
    type: str
    value: str


class ActionProposeIn(StrictModel):
    claim_id: str
    action_type: str
    risk_tier: Literal["L0", "L1", "L2", "L3"]
    target: TargetIn
    params: dict[str, Any] = Field(default_factory=dict)
    rollback_plan: dict[str, Any] | None = None
    idempotency_key: str | None = None


class FalsePositiveRegistrationIn(StrictModel):
    ttl_seconds: int = Field(ge=60, le=604800)


class ActionApproveIn(StrictModel):
    decision: Literal["approved", "rejected"]
    reason: str = Field(min_length=1, max_length=2000)
    evidence_snapshot_hash: str = Field(
        pattern=r"^sha256:[a-f0-9]{64}$"
    )
    false_positive_registration: FalsePositiveRegistrationIn | None = None


class ActionExecuteIn(StrictModel):
    dry_run: bool = False


class ActionRollbackIn(StrictModel):
    reason: str = Field(min_length=1, max_length=2000)
    idempotency_key: str | None = None


class FpRevokeIn(StrictModel):
    reason: str = Field(min_length=1, max_length=2000)


class CloseCaseIn(StrictModel):
    resolution: Literal[
        "true_positive", "false_positive", "duplicate", "risk_accepted", "other"
    ]
    reason: str = Field(min_length=1, max_length=4000)
    expected_state_version: int = Field(ge=1)


class CaseUpdateIn(StrictModel):
    assignee: str | None = Field(default=None, max_length=128)
    sla_due_at: str | None = Field(default=None, max_length=40)
    tags: list[str] | None = Field(default=None, max_length=20)


class CommentIn(StrictModel):
    body: str = Field(min_length=1, max_length=4000)


class SessionLoginIn(StrictModel):
    username: str | None = Field(default=None, min_length=1, max_length=128)
    password: str | None = Field(default=None, min_length=1, max_length=4096)
    token: str | None = Field(default=None, min_length=1, max_length=4096)
