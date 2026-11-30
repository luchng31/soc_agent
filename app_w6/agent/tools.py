"""Guarded tool gateway for the multi-agent investigator and responder.

Only tools in this registry can be called.  Every call is argument-validated,
budget-checked, persisted in ``tool_calls`` and appended to the hash-chained
audit as ``agent.tool_call``.  The gateway never executes an action: it only
creates a proposal through the existing RTA path.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app_bare import actions, investigator
from app_bare import server as core
from app_bare.evidence import entity_key

from ..metrics import METRICS
from .budget import Budget, BudgetExceeded
from .state import EntityType


class ToolError(RuntimeError):
    pass


class ToolNotAllowed(ToolError):
    pass


class ToolArgumentError(ToolError):
    pass


class ToolBudgetExceeded(ToolError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ToolExecutionError(ToolError):
    pass


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EmptyArgs(_Args):
    pass


class LimitArgs(_Args):
    limit: int = Field(default=20, ge=1, le=50)


class TargetRef(_Args):
    type: EntityType
    value: str = Field(min_length=1, max_length=256)


class ProposeActionArgs(_Args):
    claim_id: str = Field(min_length=1, max_length=64)
    action_type: str = Field(min_length=1, max_length=64)
    risk_tier: str = Field(pattern=r"^L[0-2]$")
    target: TargetRef
    params: dict[str, Any] = Field(default_factory=dict)
    rollback_plan: str | None = Field(default=None, max_length=1000)


_ACTION_TARGET_TYPES = {
    "block_ip": "ip",
    "quarantine_file": "file",
    "open_ticket": "other",
    "notify": "other",
    "isolate_host": "host",
    "disable_user": "user",
}


@dataclass
class ToolContext:
    conn: Any
    settings: Any
    case_id: str
    trace_id: str
    actor: str


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    args_model: type[_Args]
    handler: Callable[[ToolContext, Any], dict[str, Any]]
    write: bool = False


def _case_row(ctx: ToolContext) -> Any:
    row = ctx.conn.execute(
        "SELECT * FROM cases WHERE id = ?", (ctx.case_id,)
    ).fetchone()
    if row is None:
        raise ToolExecutionError("case not found")
    return row


def _json_value(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(str(value))
    except (TypeError, ValueError):
        return default


def _case_summary(ctx: ToolContext, _args: EmptyArgs) -> dict[str, Any]:
    case = _case_row(ctx)
    counts = {}
    for table in ("alerts", "evidence", "claims", "actions"):
        row = ctx.conn.execute(
            f"SELECT COUNT(*) AS n FROM {table} WHERE case_id = ?",
            (ctx.case_id,),
        ).fetchone()
        counts[table] = int(row["n"])
    claims = ctx.conn.execute(
        "SELECT claim_id, claim_type, text, status, confidence "
        "FROM claims WHERE case_id = ? ORDER BY created_at DESC LIMIT 10",
        (ctx.case_id,),
    ).fetchall()
    return {
        "case": {
            "case_id": case["id"],
            "title": case["title"],
            "status": case["status"],
            "severity": case["severity"],
            "scenario_id": case["scenario_id"],
            "created_at": case["created_at"],
        },
        "counts": counts,
        "claims": [
            {
                "claim_id": row["claim_id"],
                "claim_type": row["claim_type"],
                "text": row["text"],
                "status": row["status"],
                "confidence": float(row["confidence"]),
            }
            for row in claims
        ],
    }


def _list_alerts(ctx: ToolContext, args: LimitArgs) -> dict[str, Any]:
    rows = ctx.conn.execute(
        "SELECT * FROM alerts WHERE case_id = ? ORDER BY observed_at ASC LIMIT ?",
        (ctx.case_id, args.limit),
    ).fetchall()
    return {
        "alerts": [
            {
                "alert_id": row["id"],
                "source": row["source"],
                "source_type": row["source_type"],
                "rule_id": row["rule_id"],
                "title": row["title"],
                "description": row["description"],
                "severity": row["severity"],
                "observed_at": row["observed_at"],
                "taint": row["taint"],
                "entities": _json_value(row["payload"], {}).get("entities", []),
            }
            for row in rows
        ]
    }


def _list_evidence(ctx: ToolContext, args: LimitArgs) -> dict[str, Any]:
    rows = ctx.conn.execute(
        "SELECT * FROM evidence WHERE case_id = ? "
        "ORDER BY observed_at DESC LIMIT ?",
        (ctx.case_id, args.limit),
    ).fetchall()
    return {
        "evidence": [
            {
                "evidence_id": row["evidence_id"],
                "source_type": row["source_type"],
                "source_group": row["source_group"],
                "source": row["source"],
                "observed_at": row["observed_at"],
                "trust": row["trust"],
                "summary": row["summary"],
                "entity_refs": _json_value(row["entity_refs"], []),
            }
            for row in rows
        ]
    }


def _list_claims(ctx: ToolContext, _args: EmptyArgs) -> dict[str, Any]:
    rows = ctx.conn.execute(
        "SELECT claim_id, claim_type, text, status, confidence, verifier_notes "
        "FROM claims WHERE case_id = ? ORDER BY created_at ASC",
        (ctx.case_id,),
    ).fetchall()
    return {
        "claims": [
            {
                "claim_id": row["claim_id"],
                "claim_type": row["claim_type"],
                "text": row["text"],
                "status": row["status"],
                "confidence": float(row["confidence"]),
                "verifier_notes": str(row["verifier_notes"] or "")[:300],
            }
            for row in rows
        ]
    }


def _run_investigation(ctx: ToolContext, _args: EmptyArgs) -> dict[str, Any]:
    try:
        summary = investigator.run_investigation(
            ctx.conn, ctx.case_id, ctx.trace_id, "agent:investigator"
        )
    except investigator.InvestigatorError as exc:
        return {
            "available": False,
            "reason": type(exc).__name__,
            "message": str(exc)[:300],
        }
    return {"available": True, "summary": summary}


def _grounded_entities(
    conn: Any, case_id: str, claim_id: str
) -> set[str]:
    keys = {
        str(row["entity_key"])
        for row in conn.execute(
            "SELECT entity_key FROM claim_entities WHERE claim_id = ?",
            (claim_id,),
        ).fetchall()
    }
    keys.update(
        str(row["entity_key"])
        for row in conn.execute(
            "SELECT DISTINCT ee.entity_key FROM claim_evidence ce "
            "JOIN evidence_entities ee ON ee.evidence_id = ce.evidence_id "
            "WHERE ce.claim_id = ? AND ce.evidence_id IN "
            "(SELECT evidence_id FROM evidence WHERE case_id = ?)",
            (claim_id, case_id),
        ).fetchall()
    )
    return keys


def _propose_action(ctx: ToolContext, args: ProposeActionArgs) -> dict[str, Any]:
    claim = ctx.conn.execute(
        "SELECT claim_id, status FROM claims WHERE claim_id = ? AND case_id = ?",
        (args.claim_id, ctx.case_id),
    ).fetchone()
    if claim is None:
        raise ToolExecutionError("claim not found in this case")
    if str(claim["status"]) != "supported":
        raise ToolExecutionError("claim is not supported")
    if args.risk_tier in {"L1", "L2"} and not (args.rollback_plan or "").strip():
        raise ToolArgumentError("rollback_plan is required for L1/L2")
    expected_type = _ACTION_TARGET_TYPES.get(args.action_type)
    if expected_type is not None and args.target.type != expected_type:
        raise ToolArgumentError(
            f"{args.action_type} requires target type {expected_type}, "
            f"got {args.target.type}"
        )
    if args.risk_tier in {"L1", "L2"}:
        grounded = _grounded_entities(ctx.conn, ctx.case_id, args.claim_id)
        if entity_key(args.target.type, args.target.value) not in grounded:
            raise ToolArgumentError("target is not grounded in the claim evidence")
    spec = {
        "claim_id": args.claim_id,
        "action_type": args.action_type,
        "risk_tier": args.risk_tier,
        "target": {"type": args.target.type, "value": args.target.value},
        "params": dict(args.params),
        "rollback_plan": args.rollback_plan,
        "requested_by": "agent:responder",
        "idempotency_key": _idempotency_key(ctx.case_id, args),
    }
    return actions.propose_action(
        ctx.conn,
        ctx.case_id,
        spec,
        ctx.trace_id,
        policy_decision=None,
        auto_execute=False,
    )


def _idempotency_key(case_id: str, args: ProposeActionArgs) -> str:
    payload = {
        "case_id": case_id,
        "claim_id": args.claim_id,
        "action_type": args.action_type,
        "risk_tier": args.risk_tier,
        "target": args.target.model_dump(),
        "params": args.params,
    }
    digest = hashlib.sha256(
        core.canonical_json(payload).encode("utf-8")
    ).hexdigest()
    return f"agent-{digest[:40]}"


TOOLS: dict[str, ToolSpec] = {
    "case_summary": ToolSpec(
        "case_summary",
        "Read the case status, counts and current claims. No arguments.",
        EmptyArgs,
        _case_summary,
    ),
    "list_alerts": ToolSpec(
        "list_alerts",
        "List the case alerts, newest evidence context included.",
        LimitArgs,
        _list_alerts,
    ),
    "list_evidence": ToolSpec(
        "list_evidence",
        "List evidence with IDs, trust, time and entity refs. Use these IDs "
        "when drafting claims.",
        LimitArgs,
        _list_evidence,
    ),
    "list_claims": ToolSpec(
        "list_claims",
        "List existing claims and their verification status.",
        EmptyArgs,
        _list_claims,
    ),
    "run_investigation": ToolSpec(
        "run_investigation",
        "Run the deterministic loghub investigator. Returns available=false "
        "when SOC_LOGHUB_URL is not configured.",
        EmptyArgs,
        _run_investigation,
        write=True,
    ),
    "propose_action": ToolSpec(
        "propose_action",
        "Propose a containment action for a supported claim. L0-L2 only; "
        "creates a proposal, never executes it.",
        ProposeActionArgs,
        _propose_action,
        write=True,
    ),
}


def tool_catalog() -> list[dict[str, Any]]:
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "arguments": spec.args_model.model_json_schema(),
            "write": spec.write,
        }
        for spec in TOOLS.values()
    ]


class ToolGateway:
    def __init__(
        self,
        conn: Any,
        settings: Any,
        *,
        case_id: str,
        trace_id: str,
        actor: str,
        budget: Budget,
        allowed_tools: list[str] | None = None,
    ) -> None:
        self.conn = conn
        self.settings = settings
        self.case_id = case_id
        self.trace_id = trace_id
        self.actor = actor
        self.budget = budget
        self.allowed_tools = set(allowed_tools) if allowed_tools else None
        self.last_result: dict[str, Any] | None = None

    def allow(self, names: list[str]) -> None:
        self.allowed_tools = set(names)

    def call(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        arguments = dict(arguments or {})
        spec = TOOLS.get(name)
        if spec is None:
            self._record(name, arguments, None, "denied", "unknown_tool", 0)
            raise ToolNotAllowed(f"unknown tool: {name}")
        if self.allowed_tools is not None and name not in self.allowed_tools:
            self._record(name, arguments, None, "denied", "not_in_plan", 0)
            raise ToolNotAllowed(f"tool not in plan: {name}")
        try:
            args = spec.args_model.model_validate(arguments)
        except ValidationError as exc:
            self._record(name, arguments, None, "denied", "invalid_arguments", 0)
            raise ToolArgumentError(str(exc)) from exc
        try:
            self.budget.add_tool()
        except BudgetExceeded as exc:
            self._record(name, arguments, None, "denied", f"budget:{exc.reason}", 0)
            raise ToolBudgetExceeded(exc.reason) from exc

        ctx = ToolContext(
            conn=self.conn,
            settings=self.settings,
            case_id=self.case_id,
            trace_id=self.trace_id,
            actor=self.actor,
        )
        started = time.monotonic()
        try:
            result = spec.handler(ctx, args)
        except ToolError as exc:
            latency = max(int((time.monotonic() - started) * 1000), 1)
            self._record(name, arguments, None, "error", str(exc)[:1000], latency)
            raise
        except Exception as exc:
            latency = max(int((time.monotonic() - started) * 1000), 1)
            self._record(
                name, arguments, None, "error", f"{type(exc).__name__}: {exc}"[:1000], latency
            )
            raise ToolExecutionError(f"{name}: {exc}") from exc
        latency = max(int((time.monotonic() - started) * 1000), 1)
        self._record(name, arguments, result, "ok", None, latency)
        self.last_result = result
        return result

    def _record(
        self,
        tool: str,
        arguments: dict[str, Any],
        result: dict[str, Any] | None,
        status: str,
        error: str | None,
        latency_ms: int,
    ) -> None:
        METRICS.observe_tool(tool, status)
        try:
            args_hash = hashlib.sha256(
                core.canonical_json(arguments).encode("utf-8")
            ).hexdigest()
        except Exception:
            args_hash = hashlib.sha256(repr(arguments).encode("utf-8")).hexdigest()
        result_hash = None
        if result is not None:
            try:
                result_hash = hashlib.sha256(
                    core.canonical_json(result).encode("utf-8")
                ).hexdigest()
            except Exception:
                result_hash = hashlib.sha256(repr(result).encode("utf-8")).hexdigest()
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            self.conn.execute(
                "INSERT INTO tool_calls "
                "(call_id, case_id, trace_id, agent, tool, args_hash, result_hash, "
                " status, error, latency_ms, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(uuid.uuid4()),
                    self.case_id,
                    self.trace_id,
                    "tool_gateway",
                    tool,
                    args_hash,
                    result_hash,
                    status,
                    error,
                    latency_ms,
                    core.now_iso(),
                ),
            )
            core.append_audit(
                self.conn,
                self.case_id,
                self.trace_id,
                self.actor,
                "agent.tool_call",
                {
                    "tool": tool,
                    "status": status,
                    "args_hash": args_hash,
                    "result_hash": result_hash,
                    "latency_ms": latency_ms,
                    "error": error,
                },
            )
            self.conn.execute("COMMIT")
        except Exception:
            try:
                self.conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
