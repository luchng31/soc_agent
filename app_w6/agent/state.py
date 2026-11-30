"""Typed contracts shared by the multi-agent nodes.

The graph state is a TypedDict so LangGraph can checkpoint it as JSON.  Node
inputs and outputs are strict Pydantic models; the model output never reaches
the domain tables without passing one of these schemas.
"""

from __future__ import annotations

from typing import Any, Literal, NotRequired, TypedDict

from pydantic import BaseModel, ConfigDict, Field

EntityType = Literal[
    "host", "user", "ip", "domain", "file", "process", "cloud_resource", "other"
]
EntityRole = Literal["source", "target", "actor", "victim", "related"]
TriageTool = Literal["read_alert", "read_asset", "read_identity", "read_intel"]
ToolName = Literal[
    "case_summary",
    "list_alerts",
    "list_evidence",
    "list_claims",
    "run_investigation",
    "propose_action",
]
ClaimType = Literal[
    "observation",
    "inference",
    "hypothesis",
    "attribution",
    "impact",
    "action_rationale",
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EntityRef(StrictModel):
    type: EntityType
    value: str = Field(min_length=1, max_length=256)
    role: EntityRole | None = None


class Hypothesis(StrictModel):
    claim_type: Literal["observation", "inference", "impact", "attribution"]
    text: str = Field(min_length=1, max_length=1000)
    entity_refs: list[EntityRef] = Field(default_factory=list, max_length=32)


class TriageOutput(StrictModel):
    severity: Literal["low", "medium", "high", "critical"]
    priority: Literal["P0", "P1", "P2", "P3"]
    entities: list[EntityRef] = Field(default_factory=list, max_length=64)
    initial_hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=8)
    recommended_tools: list[TriageTool] = Field(default_factory=list, max_length=4)
    rationale: str = Field(min_length=1, max_length=2000)


class PlannerOutput(StrictModel):
    objective: str = Field(min_length=1, max_length=1000)
    allowed_tools: list[ToolName] = Field(min_length=1, max_length=6)
    max_steps: int = Field(ge=1, le=6)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=8)
    rationale: str = Field(min_length=1, max_length=2000)


class TimeWindow(StrictModel):
    not_before: str = Field(min_length=1, max_length=40)
    not_after: str = Field(min_length=1, max_length=40)


class ClaimDraft(StrictModel):
    claim_key: str = Field(pattern=r"^[a-z0-9_]{1,64}$")
    claim_type: ClaimType
    text: str = Field(min_length=1, max_length=1000)
    confidence: float = Field(ge=0.0, le=1.0)
    entities: list[str] = Field(default_factory=list, max_length=16)
    evidence_ids: list[str] = Field(default_factory=list, max_length=16)
    time_window: TimeWindow | None = None


class InvestigatorDecision(StrictModel):
    action: Literal["call_tool", "finish"]
    tool: ToolName | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    claim_drafts: list[ClaimDraft] = Field(default_factory=list, max_length=8)
    summary: str | None = Field(default=None, max_length=2000)
    rationale: str = Field(min_length=1, max_length=2000)


class ResponderOutput(StrictModel):
    action: Literal["none", "propose"]
    claim_id: str | None = None
    action_type: (
        Literal[
            "block_ip",
            "isolate_host",
            "disable_user",
            "open_ticket",
            "notify",
            "quarantine_file",
        ]
        | None
    ) = None
    risk_tier: Literal["L0", "L1", "L2"] | None = None
    target: EntityRef | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    rollback_plan: str | None = Field(default=None, max_length=1000)
    rationale: str = Field(min_length=1, max_length=2000)


class AgentState(TypedDict):
    case_id: str
    trace_id: str
    actor: str
    step: NotRequired[int]
    max_steps: NotRequired[int]
    phase: NotRequired[str]
    state_version: NotRequired[int]
    severity: NotRequired[str]
    alerts: NotRequired[list[dict]]
    triage: NotRequired[dict | None]
    plan: NotRequired[dict | None]
    allowed_tools: NotRequired[list[str]]
    tool_results: NotRequired[list[dict]]
    seen_calls: NotRequired[list[str]]
    no_new_evidence: NotRequired[int]
    investigation_steps: NotRequired[int]
    claim_drafts: NotRequired[list[dict]]
    claims: NotRequired[list[dict]]
    verification_feedback: NotRequired[list[dict]]
    reinvestigate_rounds: NotRequired[int]
    action: NotRequired[dict | None]
    summary: NotRequired[str | None]
    budget: NotRequired[dict]
    stop_reason: NotRequired[str | None]
    error: NotRequired[str | None]
