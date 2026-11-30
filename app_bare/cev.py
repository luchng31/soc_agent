"""Claim–Evidence Verification (CEV) v0.

The verifier is deterministic. It never asks an LLM to decide the final
status; the status is derived from evidence links and explicit checks.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from .evidence import claim_bundle, decode_entity_refs, parse_iso
from .server import append_audit, canonical_json, now_iso

HIGH_IMPACT_CLAIMS = {"impact", "attribution", "action_rationale"}
EFFECTIVE_COUNTER_TRUST = {"trusted", "mixed", "derived"}


def _check(name: str, passed: bool, reason: str) -> dict[str, Any]:
    return {"name": name, "passed": passed, "reason": reason}


def _temporal_check(
    bundle: dict[str, Any],
    all_evidence: list[sqlite3.Row],
) -> tuple[bool, str]:
    window = bundle["time_window"]
    if window is None:
        return False, "claim has no time window"
    try:
        not_before = parse_iso(window["not_before"])
        not_after = parse_iso(window["not_after"])
        claim_created = parse_iso(bundle["claim"]["created_at"])
    except ValueError as exc:
        return False, f"invalid claim/window timestamp: {exc}"
    if not_before > not_after:
        return False, "time window start is after end"
    if not all_evidence:
        return False, "claim has no linked evidence"
    for evidence in all_evidence:
        try:
            observed = parse_iso(evidence["observed_at"])
        except ValueError as exc:
            return False, f"invalid evidence timestamp: {exc}"
        if observed < not_before or observed > not_after:
            return False, (
                f"evidence {evidence['evidence_id']} observed outside "
                f"{window['not_before']}..{window['not_after']}"
            )
        if observed > claim_created:
            return False, (
                f"evidence {evidence['evidence_id']} observed after claim creation"
            )
    return True, "all linked evidence is inside the claim window"


def verify_claim(
    conn: sqlite3.Connection,
    claim_id: str,
    trace_id: str = "scenario",
) -> dict[str, Any]:
    bundle = claim_bundle(conn, claim_id)
    if bundle is None:
        raise ValueError(f"claim not found: {claim_id}")
    claim = bundle["claim"]
    supports = bundle["supports"]
    contradicts = bundle["contradicts"]
    context = bundle["context"]
    all_evidence = [*supports, *contradicts, *context]
    checks: list[dict[str, Any]] = []

    linked_ids = {row["evidence_id"] for row in all_evidence}
    case_rows = conn.execute(
        "SELECT evidence_id FROM evidence WHERE case_id = ?",
        (claim["case_id"],),
    ).fetchall()
    case_ids = {row["evidence_id"] for row in case_rows}
    missing = sorted(linked_ids - case_ids)
    referential_ok = not missing
    checks.append(
        _check(
            "referential_integrity",
            referential_ok,
            "all linked evidence belongs to the claim case"
            if referential_ok
            else f"evidence outside case: {missing}",
        )
    )

    claim_entities = [row["entity_key"] for row in bundle["claim_entities"]]
    support_entities = {
        entity for row in supports for entity in decode_entity_refs(row)
    }
    missing_entities = sorted(set(claim_entities) - support_entities)
    entity_ok = bool(claim_entities) and not missing_entities
    if not claim_entities:
        entity_reason = "claim has no entity refs"
    elif missing_entities:
        entity_reason = f"claim entities not grounded: {missing_entities}"
    else:
        entity_reason = "all claim entities appear in supporting evidence"
    checks.append(_check("entity_grounding", entity_ok, entity_reason))

    temporal_ok, temporal_reason = _temporal_check(bundle, all_evidence)
    checks.append(_check("temporal_grounding", temporal_ok, temporal_reason))

    effective_counters = [
        row for row in contradicts if row["trust"] in EFFECTIVE_COUNTER_TRUST
    ]
    contradiction = bool(effective_counters)
    checks.append(
        _check(
            "contradiction_check",
            not contradiction,
            "effective counter-evidence found"
            if contradiction
            else (
                "only untrusted counter-evidence; ignored"
                if contradicts
                else "no counter-evidence"
            ),
        )
    )

    support_groups = {row["source_group"] for row in supports}
    high_impact = claim["claim_type"] in HIGH_IMPACT_CLAIMS
    independence_ok = (not high_impact) or len(support_groups) >= 2
    checks.append(
        _check(
            "source_independence",
            independence_ok,
            f"{len(support_groups)} independent source group(s)"
            + ("; high-impact claim requires 2" if high_impact else ""),
        )
    )

    support_trusts = {row["trust"] for row in supports}
    taint_ok = bool(supports) and not (
        len(support_trusts) == 1 and "untrusted" in support_trusts
    )
    checks.append(
        _check(
            "taint_check",
            taint_ok,
            "support includes trusted/mixed/derived evidence"
            if taint_ok
            else "all supporting evidence is untrusted",
        )
    )

    support_ok = bool(supports)
    checks.append(
        _check(
            "support_present",
            support_ok,
            "at least one supporting evidence"
            if support_ok
            else "no supporting evidence",
        )
    )

    blocking_checks = {
        "referential_integrity",
        "entity_grounding",
        "temporal_grounding",
        "source_independence",
        "taint_check",
        "support_present",
    }
    if contradiction:
        status = "refuted"
    elif not all(
        check["passed"] for check in checks if check["name"] in blocking_checks
    ):
        status = "insufficient"
    else:
        status = "supported"

    notes = canonical_json(
        {
            "checks": checks,
            "support_count": len(supports),
            "counter_count": len(contradicts),
            "source_groups": sorted(support_groups),
        }
    )
    if len(notes) > 4000:
        notes = notes[:3990] + "...[truncated]"
    verified_at = now_iso()
    conn.execute(
        "UPDATE claims SET status = ?, verified_at = ?, verifier_notes = ? "
        "WHERE claim_id = ?",
        (status, verified_at, notes, claim_id),
    )
    append_audit(
        conn,
        claim["case_id"],
        trace_id,
        "agent:verifier",
        "claim.verified",
        {
            "claim_id": claim_id,
            "status": status,
            "checks": {check["name"]: check["passed"] for check in checks},
        },
    )
    return {
        "claim_id": claim_id,
        "status": status,
        "checks": checks,
        "support_count": len(supports),
        "counter_count": len(contradicts),
        "source_groups": sorted(support_groups),
        "verifier_notes": notes,
    }


def verify_case_claims(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str = "scenario",
) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT claim_id FROM claims WHERE case_id = ? ORDER BY created_at, claim_id",
        (case_id,),
    ).fetchall()
    return [verify_claim(conn, row["claim_id"], trace_id) for row in rows]
