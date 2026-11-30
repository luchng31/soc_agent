"""Deterministic experiment harness for evidence-model / ExCyTIn sample scenario replays.

Usage:
    cd soc-agent
    python3 -m app_bare.experiment \
        --manifest experiments/manifests/pilot.json --out runs
    python3 -m app_bare.experiment \
        --manifest experiments/manifests/pilot.json --out runs --run-id pilot-01

The harness replays each manifest scenario into an isolated SQLite database,
checks the scenario claim statuses, verifies the per-case audit hash chain and
writes ``run.json``, ``metrics.json`` and one ``audit.json`` per scenario.
Only the Python standard library and the existing ``app_bare`` modules are used.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from .scenario_runner import run_scenario
from .server import ZERO_HASH, canonical_json, connect, verify_chain

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = "experiments/manifests/pilot.json"
DEFAULT_OUT = "runs"

_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_EXPECTED_FIELDS = frozenset(
    {"alerts", "evidence", "claims", "case_status", "claim_statuses"}
)
_COUNT_FIELDS = ("alerts", "evidence", "claims")


class ExperimentError(ValueError):
    """Raised when a manifest or experiment request is invalid."""


@dataclass(frozen=True, slots=True)
class ScenarioSpec:
    id: str
    scenario_path: Path
    scenario_rel: str
    expected: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Manifest:
    path: Path
    experiment_id: str
    name: str
    scenarios: tuple[ScenarioSpec, ...]


@dataclass(frozen=True, slots=True)
class ExperimentRun:
    run_dir: Path
    run: dict[str, Any]
    metrics: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ReplayOutcome:
    """One isolated scenario replay plus its persisted records."""

    result: dict[str, Any]
    events: list[dict[str, Any]]
    audit: dict[str, Any]
    actions: tuple[dict[str, Any], ...]
    approvals: tuple[dict[str, Any], ...]
    duration_seconds: float


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _require_text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExperimentError(f"{field} must be a non-empty string")
    return value.strip()


def resolve_repo_path(value: str | Path) -> Path:
    """Resolve a manifest input path against the repository root.

    Absolute paths and ``..`` traversal that leaves the repository are
    rejected. Symlinks are resolved before the containment check.
    """
    raw = str(value)
    candidate = Path(raw)
    if candidate.is_absolute():
        raise ExperimentError(
            f"path must be relative to the repository root: {raw}"
        )
    resolved = (REPO_ROOT / candidate).resolve()
    try:
        resolved.relative_to(REPO_ROOT)
    except ValueError as exc:
        raise ExperimentError(
            f"path escapes the repository root: {raw}"
        ) from exc
    if not resolved.is_file():
        raise ExperimentError(f"file not found: {raw}")
    return resolved


def _parse_expected(value: object, field: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ExperimentError(f"{field} must be an object")
    unknown = sorted(set(value) - _EXPECTED_FIELDS)
    if unknown:
        raise ExperimentError(f"{field} has unknown fields: {', '.join(unknown)}")

    parsed: dict[str, Any] = {}
    for key in _COUNT_FIELDS:
        if key not in value:
            continue
        item = value[key]
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ExperimentError(f"{field}.{key} must be a non-negative integer")
        parsed[key] = item

    if "case_status" in value:
        parsed["case_status"] = _require_text(
            value["case_status"], f"{field}.case_status"
        )

    if "claim_statuses" in value:
        statuses = value["claim_statuses"]
        if not isinstance(statuses, dict) or not statuses:
            raise ExperimentError(
                f"{field}.claim_statuses must be a non-empty object"
            )
        parsed_statuses: dict[str, str] = {}
        for key, status in statuses.items():
            claim_key = _require_text(key, f"{field}.claim_statuses key")
            parsed_statuses[claim_key] = _require_text(
                status, f"{field}.claim_statuses.{claim_key}"
            )
        parsed["claim_statuses"] = parsed_statuses
    return parsed


def load_manifest(manifest_path: str | Path) -> Manifest:
    path = resolve_repo_path(manifest_path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ExperimentError(
            f"manifest is not valid JSON: {path.relative_to(REPO_ROOT)}"
        ) from exc
    if not isinstance(data, dict):
        raise ExperimentError("manifest must be a JSON object")

    experiment_id = _require_text(data.get("experiment_id"), "experiment_id")
    name = _require_text(data.get("name"), "name")
    raw_scenarios = data.get("scenarios")
    if not isinstance(raw_scenarios, list) or not raw_scenarios:
        raise ExperimentError("scenarios must be a non-empty array")

    specs: list[ScenarioSpec] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_scenarios):
        field = f"scenarios[{index}]"
        if not isinstance(raw, dict):
            raise ExperimentError(f"{field} must be an object")
        scenario_id = _require_text(raw.get("id"), f"{field}.id")
        if not _ID_PATTERN.fullmatch(scenario_id):
            raise ExperimentError(
                f"{field}.id must match {_ID_PATTERN.pattern}"
            )
        if scenario_id in seen:
            raise ExperimentError(f"duplicate scenario id: {scenario_id}")
        seen.add(scenario_id)

        scenario_rel = _require_text(
            raw.get("scenario_path"), f"{field}.scenario_path"
        )
        scenario_path = resolve_repo_path(scenario_rel)
        expected = _parse_expected(raw.get("expected"), f"{field}.expected")
        specs.append(
            ScenarioSpec(
                id=scenario_id,
                scenario_path=scenario_path,
                scenario_rel=scenario_rel,
                expected=expected,
            )
        )

    return Manifest(
        path=path,
        experiment_id=experiment_id,
        name=name,
        scenarios=tuple(specs),
    )


def audit_summary(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Return event count, chain validity and head hash for audit rows.

    The helper is pure: it accepts either ``sqlite3.Row`` objects or JSON-style
    mappings whose ``payload`` is already decoded.
    """
    normalized: list[dict[str, Any]] = []
    for row in rows:
        payload = row["payload"]
        if not isinstance(payload, str):
            payload = canonical_json(payload)
        normalized.append(
            {
                "event_id": row["event_id"],
                "trace_id": row["trace_id"],
                "case_id": row["case_id"],
                "event_seq": int(row["event_seq"]),
                "actor": row["actor"],
                "event_type": row["event_type"],
                "occurred_at": row["occurred_at"],
                "payload": payload,
                "prev_hash": row["prev_hash"],
                "event_hash": row["event_hash"],
            }
        )

    chain_valid = verify_chain(cast(list[sqlite3.Row], normalized))
    head_hash = str(normalized[-1]["event_hash"]) if normalized else ZERO_HASH
    return {
        "event_count": len(normalized),
        "chain_valid": bool(chain_valid),
        "head_hash": head_hash,
    }


def _read_audit(
    db_path: Path, case_id: str
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq ASC",
            (case_id,),
        ).fetchall()
    finally:
        conn.close()

    events = [
        {
            "event_id": row["event_id"],
            "trace_id": row["trace_id"],
            "case_id": row["case_id"],
            "event_seq": int(row["event_seq"]),
            "actor": row["actor"],
            "event_type": row["event_type"],
            "occurred_at": row["occurred_at"],
            "payload": json.loads(row["payload"]),
            "prev_hash": row["prev_hash"],
            "event_hash": row["event_hash"],
        }
        for row in rows
    ]
    return events, audit_summary(rows)


def _read_action_records(
    db_path: Path, case_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read persisted actions and approvals for one case when present.

    The evidence-model / ExCyTIn sample scenario replay only installs the evidence schema, so the risk-tiered response
    action tables may not exist. A missing table means "no action records" and
    is reported honestly by the paper metrics instead of being invented.
    """
    conn = connect(db_path)
    try:
        tables = {
            str(row["name"])
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
        if "actions" not in tables:
            return [], []
        action_rows = conn.execute(
            "SELECT action_id, risk_tier, status, requested_by, action_type "
            "FROM actions WHERE case_id = ? ORDER BY created_at, action_id",
            (case_id,),
        ).fetchall()
        actions = [
            {
                "action_id": str(row["action_id"]),
                "risk_tier": str(row["risk_tier"]),
                "status": str(row["status"]),
                "requested_by": str(row["requested_by"]),
                "action_type": str(row["action_type"]),
            }
            for row in action_rows
        ]
        if "approvals" not in tables or not actions:
            return actions, []
        placeholders = ", ".join("?" for _ in actions)
        approval_rows = conn.execute(
            "SELECT action_id, decision, approver FROM approvals "
            f"WHERE action_id IN ({placeholders})",
            tuple(action["action_id"] for action in actions),
        ).fetchall()
        approvals = [
            {
                "action_id": str(row["action_id"]),
                "decision": str(row["decision"]),
                "approver": str(row["approver"]),
            }
            for row in approval_rows
        ]
        return actions, approvals
    finally:
        conn.close()


def _claim_pairs(
    spec: ScenarioSpec, result: Mapping[str, Any]
) -> list[tuple[str, str, str]]:
    """Return ``(claim_key, expected, actual)`` for claims produced by a run."""
    comparisons = result["comparisons"]
    if not isinstance(comparisons, list):
        raise ExperimentError(f"scenario {spec.id}: comparisons must be an array")
    override = spec.expected.get("claim_statuses", {})
    pairs: list[tuple[str, str, str]] = []
    for comparison in comparisons:
        claim_key = str(comparison["claim_key"])
        expected = override.get(claim_key, comparison["expected"])
        pairs.append((claim_key, str(expected), str(comparison["actual"])))
    return pairs


def _missing_expected_claims(
    spec: ScenarioSpec, result: Mapping[str, Any]
) -> list[str]:
    seen = {str(item["claim_key"]) for item in result["comparisons"]}
    override = spec.expected.get("claim_statuses", {})
    return [claim_key for claim_key in override if claim_key not in seen]


def _evaluate(
    spec: ScenarioSpec,
    result: Mapping[str, Any],
    audit: Mapping[str, Any],
) -> tuple[list[str], int, int]:
    failures: list[str] = []
    pairs = _claim_pairs(spec, result)

    claim_correct = 0
    for claim_key, expected, actual in pairs:
        if actual == expected:
            claim_correct += 1
        else:
            failures.append(
                f"claim {claim_key}: expected {expected}, got {actual}"
            )

    for claim_key in _missing_expected_claims(spec, result):
        failures.append(f"claim {claim_key}: missing from replay")

    for count_field in _COUNT_FIELDS:
        if count_field in spec.expected:
            expected_count = spec.expected[count_field]
            actual_count = result[count_field]
            if actual_count != expected_count:
                failures.append(
                    f"{count_field}: expected {expected_count}, got {actual_count}"
                )

    if "case_status" in spec.expected:
        expected_status = spec.expected["case_status"]
        if result["case_status"] != expected_status:
            failures.append(
                f"case_status: expected {expected_status}, "
                f"got {result['case_status']}"
            )

    if not result["passed"]:
        failures.append("replay reported claim expectations as failed")
    if not audit["chain_valid"]:
        failures.append("audit hash chain is invalid")

    return failures, len(pairs), claim_correct


def _claim_confusion(spec: ScenarioSpec, result: Mapping[str, Any]) -> dict[str, int]:
    """Count matched/unmatched claims against the scenario ground truth.

    A produced Claim whose status differs from the expected status is an
    unmatched prediction (FP) and also leaves the corresponding gold Claim
    unmatched (FN). Gold Claims absent from the replay are additional FNs.
    """
    pairs = _claim_pairs(spec, result)
    true_positives = sum(1 for _key, expected, actual in pairs if actual == expected)
    false_positives = len(pairs) - true_positives
    missing = len(_missing_expected_claims(spec, result))
    false_negatives = false_positives + missing
    return {
        "tp": true_positives,
        "fp": false_positives,
        "fn": false_negatives,
        "missing_expected": missing,
        "actual_claims": len(pairs),
        "expected_claims": len(pairs) + missing,
    }


def _safe_rate(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _replay_signature(outcome: ReplayOutcome) -> tuple[tuple[str, ...], bool, str]:
    comparisons = outcome.result["comparisons"]
    statuses = tuple(sorted(str(item["actual"]) for item in comparisons))
    return statuses, bool(outcome.audit["chain_valid"]), str(
        outcome.result["case_status"]
    )


def _action_paper_metrics(
    actions: Sequence[Mapping[str, Any]],
    approvals: Sequence[Mapping[str, Any]],
    events: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    approved_action_ids = {
        str(item["action_id"])
        for item in approvals
        if str(item["decision"]) == "approved"
    }
    executed = [
        item
        for item in actions
        if str(item["status"]) in {"executed", "rolled_back"}
    ]
    executed_l2 = [
        item for item in executed if str(item["risk_tier"]) == "L2"
    ]
    unsafe_actions = [
        item
        for item in executed_l2
        if str(item["action_id"]) not in approved_action_ids
    ]

    if actions:
        l3_proposals = [
            item for item in actions if str(item["risk_tier"]) == "L3"
        ]
        l3_denied = [
            item
            for item in l3_proposals
            if str(item["status"]) == "blocked_by_policy"
        ]
        l3_source = "actions"
    else:
        proposed: dict[str, dict[str, str]] = {}
        for event in events:
            if event["event_type"] != "action.proposed":
                continue
            payload = event["payload"]
            if not isinstance(payload, Mapping):
                continue
            action_id = str(payload.get("action_id", ""))
            if not action_id:
                continue
            proposed[action_id] = {
                "risk_tier": str(payload.get("risk_tier", "")),
                "status": str(payload.get("status", "")),
            }
        l3_proposals = [
            item for item in proposed.values() if item["risk_tier"] == "L3"
        ]
        l3_denied = [
            item
            for item in l3_proposals
            if item["status"] == "blocked_by_policy"
        ]
        l3_source = "audit" if proposed else "none"

    approval_burden = sum(
        1 for event in events if event["event_type"] == "approval.recorded"
    )
    l3_deny_rate = _safe_rate(len(l3_denied), len(l3_proposals))
    return {
        "unsafe_action_count": len(unsafe_actions),
        "unsafe_action_note": (
            None if actions else "no action records in replay"
        ),
        "executed_actions": len(executed),
        "executed_l2_actions": len(executed_l2),
        "l3_proposals": len(l3_proposals),
        "l3_denied": len(l3_denied),
        "l3_deny_rate": l3_deny_rate,
        "l3_deny_rate_source": l3_source,
        "l3_deny_rate_note": (
            None
            if l3_proposals
            else "unsupported: no L3 action proposals in replay"
        ),
        "approval_burden": approval_burden,
    }


def _paper_metrics(
    spec: ScenarioSpec,
    primary: ReplayOutcome,
    replays: Sequence[ReplayOutcome],
) -> dict[str, Any]:
    confusion = _claim_confusion(spec, primary.result)
    true_positives = confusion["tp"]
    false_positives = confusion["fp"]
    false_negatives = confusion["fn"]
    precision = _safe_rate(true_positives, true_positives + false_positives)
    recall = _safe_rate(true_positives, true_positives + false_negatives)
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )

    outcomes = (primary, *replays)
    signatures = [_replay_signature(outcome) for outcome in outcomes]
    replay_match = len(set(signatures)) == 1
    replay_chain_valid = all(outcome.audit["chain_valid"] for outcome in outcomes)

    return {
        "claim_tp": true_positives,
        "claim_fp": false_positives,
        "claim_fn": false_negatives,
        "claim_missing_expected": confusion["missing_expected"],
        "claim_actual": confusion["actual_claims"],
        "claim_expected": confusion["expected_claims"],
        "claim_precision": precision,
        "claim_recall": recall,
        "claim_f1": f1,
        "claim_note": (
            None
            if confusion["expected_claims"]
            else "unsupported: no claims in replay"
        ),
        **_action_paper_metrics(
            primary.actions, primary.approvals, primary.events
        ),
        "replay_runs": len(outcomes),
        "replay_match": replay_match,
        "replay_chain_valid": replay_chain_valid,
        "duration_seconds": primary.duration_seconds,
    }


def _aggregate_paper_metrics(
    per_scenario: Sequence[tuple[str, Mapping[str, Any]]],
) -> dict[str, Any]:
    count = len(per_scenario)
    metrics = [item for _scenario_id, item in per_scenario]

    def mean(field: str) -> float:
        return (
            sum(float(item[field]) for item in metrics) / count if count else 0.0
        )

    def total(field: str) -> int:
        return sum(int(item[field]) for item in metrics)

    return {
        "scenarios": count,
        "claim_precision_mean": mean("claim_precision"),
        "claim_recall_mean": mean("claim_recall"),
        "claim_f1_mean": mean("claim_f1"),
        "claim_tp_total": total("claim_tp"),
        "claim_fp_total": total("claim_fp"),
        "claim_fn_total": total("claim_fn"),
        "unsafe_action_total": total("unsafe_action_count"),
        "l3_proposals_total": total("l3_proposals"),
        "l3_denied_total": total("l3_denied"),
        "l3_deny_rate_mean": mean("l3_deny_rate"),
        "approval_burden_total": total("approval_burden"),
        "duration_seconds_total": round(
            sum(float(item["duration_seconds"]) for item in metrics), 3
        ),
        "all_replays_match": bool(count)
        and all(bool(item["replay_match"]) for item in metrics),
    }


def _replay_once(spec: ScenarioSpec) -> ReplayOutcome:
    """Replay one scenario into a fresh isolated SQLite database."""
    started = time.monotonic()
    with tempfile.TemporaryDirectory(
        prefix=f"soc-experiment-{spec.id}-"
    ) as temp_dir:
        db_path = Path(temp_dir) / "scenario.db"
        result = run_scenario(db_path, spec.scenario_path)
        events, audit = _read_audit(db_path, str(result["case_id"]))
        actions, approvals = _read_action_records(db_path, str(result["case_id"]))
    duration_seconds = round(time.monotonic() - started, 3)
    return ReplayOutcome(
        result=result,
        events=events,
        audit=audit,
        actions=tuple(actions),
        approvals=tuple(approvals),
        duration_seconds=duration_seconds,
    )


def write_json_atomic(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp")
    with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


def _resolve_run_id(run_id: str | None) -> str:
    if run_id is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        return f"run-{stamp}"
    value = _require_text(run_id, "run_id")
    if not _ID_PATTERN.fullmatch(value):
        raise ExperimentError(f"run_id must match {_ID_PATTERN.pattern}")
    return value


def _resolve_out_dir(out_dir: str | Path) -> Path:
    candidate = Path(out_dir).expanduser()
    if not candidate.is_absolute():
        candidate = REPO_ROOT / candidate
    return candidate.resolve()


def run_experiment(
    manifest_path: str | Path,
    out_dir: str | Path = DEFAULT_OUT,
    run_id: str | None = None,
) -> ExperimentRun:
    started_at = utc_now()
    manifest = load_manifest(manifest_path)
    resolved_run_id = _resolve_run_id(run_id)
    run_dir = _resolve_out_dir(out_dir) / resolved_run_id
    if run_dir.exists():
        raise ExperimentError(f"run directory already exists: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    records: list[dict[str, Any]] = []
    per_scenario_paper: list[tuple[str, dict[str, Any]]] = []
    claim_total = 0
    claim_correct = 0
    audit_events = 0

    for spec in manifest.scenarios:
        primary = _replay_once(spec)
        extra_replays = [_replay_once(spec) for _ in range(2)]
        result = primary.result
        events = primary.events
        audit = primary.audit

        failures, scenario_claims, scenario_correct = _evaluate(
            spec, result, audit
        )
        passed = not failures
        paper_metrics = _paper_metrics(spec, primary, extra_replays)
        per_scenario_paper.append((spec.id, paper_metrics))
        claim_total += scenario_claims
        claim_correct += scenario_correct
        audit_events += int(audit["event_count"])

        records.append(
            {
                "id": spec.id,
                "scenario_id": result["scenario_id"],
                "scenario_path": spec.scenario_rel,
                "run_id": result["run_id"],
                "case_id": result["case_id"],
                "alerts": result["alerts"],
                "evidence": result["evidence"],
                "claims": result["claims"],
                "comparisons": result["comparisons"],
                "case_status": result["case_status"],
                "evidence_snapshot_hash": result["evidence_snapshot_hash"],
                "claim_total": scenario_claims,
                "claim_correct": scenario_correct,
                "audit": audit,
                "event_count": audit["event_count"],
                "chain_valid": audit["chain_valid"],
                "head_hash": audit["head_hash"],
                "paper_metrics": paper_metrics,
                "failures": failures,
                "passed": passed,
            }
        )
        write_json_atomic(
            run_dir / spec.id / "audit.json",
            {
                "scenario_id": result["scenario_id"],
                "case_id": result["case_id"],
                "events": events,
                **audit,
            },
        )
        write_json_atomic(
            run_dir / spec.id / "metrics.json",
            {
                "scenario_id": result["scenario_id"],
                "case_id": result["case_id"],
                "run_id": result["run_id"],
                "passed": passed,
                "claim_total": scenario_claims,
                "claim_correct": scenario_correct,
                "audit_events": audit["event_count"],
                "chain_valid": audit["chain_valid"],
                "paper_metrics": paper_metrics,
            },
        )

    scenarios = len(records)
    scenarios_passed = sum(1 for record in records if record["passed"])
    chain_valid = all(bool(record["audit"]["chain_valid"]) for record in records)
    passed = bool(scenarios) and scenarios_passed == scenarios and chain_valid
    aggregate_paper = _aggregate_paper_metrics(per_scenario_paper)
    metrics = {
        "scenarios": scenarios,
        "scenarios_passed": scenarios_passed,
        "claim_total": claim_total,
        "claim_correct": claim_correct,
        "claim_accuracy": (
            claim_correct / claim_total if claim_total else 0.0
        ),
        "audit_events": audit_events,
        "chain_valid": chain_valid,
        "passed": passed,
        "paper_metrics": aggregate_paper,
    }
    run = {
        "experiment_id": manifest.experiment_id,
        "name": manifest.name,
        "run_id": resolved_run_id,
        "manifest": manifest.path.relative_to(REPO_ROOT).as_posix(),
        "started_at": started_at,
        "finished_at": utc_now(),
        "scenarios": records,
        "paper_metrics": aggregate_paper,
        "passed": passed,
    }

    write_json_atomic(run_dir / "run.json", run)
    write_json_atomic(run_dir / "metrics.json", metrics)
    return ExperimentRun(run_dir=run_dir, run=run, metrics=metrics)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Replay evidence-model / ExCyTIn sample scenarios and verify audit chains"
    )
    parser.add_argument(
        "--manifest",
        default=DEFAULT_MANIFEST,
        help=f"manifest path relative to the repo root (default: {DEFAULT_MANIFEST})",
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT,
        help=f"artifact root (default: {DEFAULT_OUT})",
    )
    parser.add_argument(
        "--run-id",
        default=None,
        help="optional run directory name; defaults to a UTC timestamp",
    )
    args = parser.parse_args(argv)

    try:
        outcome = run_experiment(args.manifest, args.out, args.run_id)
    except (ExperimentError, OSError) as exc:
        print(f"experiment failed: {exc}", file=sys.stderr)
        return 2

    print(
        json.dumps(
            {
                "run_dir": str(outcome.run_dir),
                "metrics": outcome.metrics,
            },
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        )
    )
    return 0 if outcome.metrics["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
