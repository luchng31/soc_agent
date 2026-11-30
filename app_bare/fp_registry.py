"""Risk-tiered false-positive adjudication-evidence registry.

Implements "裁决留痕式误报记忆" (verdict-registry based FP memory) for the
bare-metal slice.  Design invariants (frozen):

1. WRITE requires a human evidence source: a row is registered only after an
   APPROVER records a *rejected* decision ("误报裁决").  The registration emits
   ``analyst_verdict`` evidence (trust=trusted, source=human:approver) into the
   evidence graph and an append-only audit event.  **No code path may register
   from agent output** -- an AI self-marking loop would be the mirror image of
   alert parroting.
2. The match key is a benign semantic fingerprint over the case's primary
   alert: ``sha256(canonical_json({source_type, rule_id, sorted entity keys}))``.
   Bare alert IDs / dedup keys / IPs are never used as the key, so an attacker
   cannot whitewash unrelated alerts by replaying identifiers.
3. TTL is a hard bound (MIN 60 s, MAX 604800 s = 7 days); a fingerprint match
   is only valid while ``expires_at`` is in the future and the verdict is not
   revoked.  A feature change (different rule_id or entities) never matches.
4. Reading a hit is EVIDENCE, never a pipeline bypass: ``check_case`` materializes
   the hit as a CEV-checked ``observation`` claim (supported/refuted/insufficient)
   linked to the verdict evidence with a bounded time window
   ``[verdict_decided_at, check_now]``.  A hit does *not* close a case; the
   consumer (propose guard / orchestration) decides what "免于处置" means.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

from . import cev
from .evidence import entity_key, parse_iso
from .server import append_audit, canonical_json, now_iso

MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 604800  # 7 days

VERDICT_ACTOR = "service:fp_registry"


class FPRegistryError(ValueError):
    """Registry misuse (bad ttl, replayed approval with different body...)."""


class FPVerdictNotFound(ValueError):
    """Raised when a verdict id does not exist."""


@contextmanager
def _transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """Use one transaction unless the caller already owns one."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


def _require_aware_now(now: datetime | None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise FPRegistryError("fp_registry requires a timezone-aware now")
    return now


def _alert_entity_keys(payload: dict[str, Any] | None) -> list[str]:
    """Extract sorted entity keys from one alert payload."""
    entities = (payload or {}).get("entities") or []
    keys: list[str] = []
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        entity_type = entity.get("type")
        value = entity.get("value")
        if not isinstance(entity_type, str) or not entity_type.strip():
            continue
        if not isinstance(value, str) or not value.strip():
            continue
        keys.append(entity_key(entity_type, value))
    return sorted(set(keys))


def fingerprint_of(
    conn: sqlite3.Connection, case_id: str
) -> tuple[str, dict[str, Any]] | None:
    """Semantic fingerprint of the case's primary (first-ingested) alert.

    Key material is deliberately narrow: source_type + rule_id (may be empty)
    + the alert's semantic entity keys.  Returns ``None`` if the case has no
    alert (nothing to fingerprint).  Deterministic, no LLM.
    """
    alert = conn.execute(
        "SELECT source_type, rule_id, payload FROM alerts "
        "WHERE case_id = ? ORDER BY ingested_at ASC, id ASC LIMIT 1",
        (case_id,),
    ).fetchone()
    if alert is None:
        return None
    try:
        payload = json.loads(alert["payload"])
    except json.JSONDecodeError:
        payload = {}
    material = {
        "kind": "soc-agent.fp.fingerprint.v1",
        "source_type": alert["source_type"],
        "rule_id": alert["rule_id"] or "",
        "entity_keys": _alert_entity_keys(payload),
    }
    digest = "sha256:" + hashlib.sha256(
        canonical_json(material).encode("utf-8")
    ).hexdigest()
    return digest, material


def _json(value: str | None, default: Any = None) -> Any:
    if value is None or value == "":
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


def verdict_row_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "verdict_id": row["verdict_id"],
        "case_id": row["case_id"],
        "action_id": row["action_id"],
        "approval_id": row["approval_id"],
        "fingerprint_hash": row["fingerprint_hash"],
        "fingerprint": _json(row["fingerprint"]),
        "entity_keys": _json(row["entity_keys"]),
        "rule_id": row["rule_id"],
        "reason": row["reason"],
        "approver": row["approver"],
        "evidence_id": row["evidence_id"],
        "expires_at": row["expires_at"],
        "created_at": row["created_at"],
        "revoked_at": row["revoked_at"],
    }


def get_verdict(conn: sqlite3.Connection, verdict_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM fp_verdicts WHERE verdict_id = ?", (verdict_id,)
    ).fetchone()
    return verdict_row_dict(row) if row is not None else None


def register_false_positive(
    conn: sqlite3.Connection,
    case_id: str,
    action_id: str | None,
    approval_id: str,
    approver: str,
    reason: str,
    ttl_seconds: int,
    decided_at: str | None = None,
    trace_id: str = "w5",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Persist one human adjudication as registry verdict + trusted evidence.

    Only the approve endpoint (APPROVER role) may call this.  Registration is
    idempotent on ``approval_id``: a replay with the identical ttl reuses the
    existing verdict; a different ttl raises ``FPRegistryError``.
    """
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise FPRegistryError(
            "false_positive_registration.ttl_seconds must be an integer"
        )
    if not MIN_TTL_SECONDS <= ttl_seconds <= MAX_TTL_SECONDS:
        raise FPRegistryError(
            "false_positive_registration.ttl_seconds must be within "
            f"{MIN_TTL_SECONDS}..{MAX_TTL_SECONDS}"
        )
    reason = str(reason).strip()
    if not reason or len(reason) > 2000:
        raise FPRegistryError("reason must be 1..2000 characters")
    approver = str(approver).strip()
    if not approver:
        raise FPRegistryError("approver is required")
    now = _require_aware_now(now)
    with _transaction(conn):
        existing = conn.execute(
            "SELECT * FROM fp_verdicts WHERE approval_id = ?", (approval_id,)
        ).fetchone()
        if existing is not None:
            if existing["case_id"] != case_id:
                raise FPRegistryError(
                    "fp registration replay with a different case for the "
                    "same approval"
                )
            implied_ttl = int(
                (
                    parse_iso(str(existing["expires_at"]))
                    - parse_iso(str(existing["created_at"]))
                ).total_seconds()
            )
            if implied_ttl != ttl_seconds:
                raise FPRegistryError(
                    "fp registration replay with a different ttl for the "
                    "same approval"
                )
            return {**verdict_row_dict(existing), "reused": True}

        fingerprint_pair = fingerprint_of(conn, case_id)
        if fingerprint_pair is None:
            raise FPRegistryError(f"case {case_id} has no alert to fingerprint")
        fingerprint_hash, material = fingerprint_pair
        entity_keys = material["entity_keys"]

        verdict_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"soc-agent:{case_id}:fp_verdict:{approval_id}",
            )
        )
        content = {
            "kind": "soc-agent.fp.verdict.v1",
            "verdict_id": verdict_id,
            "fingerprint_hash": fingerprint_hash,
            "source_type": material["source_type"],
            "rule_id": material["rule_id"],
            "entity_keys": entity_keys,
        }
        content_hash = "sha256:" + hashlib.sha256(
            canonical_json(content).encode("utf-8")
        ).hexdigest()

        # Reuse the per-case evidence row when the identical verdict payload
        # has already been attached to this case (UNIQUE(case_id, content_hash)).
        evidence = conn.execute(
            "SELECT evidence_id, observed_at FROM evidence "
            "WHERE case_id = ? AND content_hash = ?",
            (case_id, content_hash),
        ).fetchone()
        if evidence is not None:
            evidence_id = str(evidence["evidence_id"])
            observed_at = str(evidence["observed_at"])
        else:
            evidence_id = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"soc-agent:{case_id}:fp_evidence:{verdict_id}",
                )
            )
            observed_at = decided_at or now.isoformat()
            created_at = now_iso()
            conn.execute(
                "INSERT INTO evidence "
                "(evidence_id, case_id, source_type, source_group, source, "
                " observed_at, collected_at, content_hash, trust, entity_refs, "
                " summary, raw_ref, tool_call_id, derived_from, created_at) "
                "VALUES (?, ?, 'analyst_verdict', 'analyst', 'human:approver', "
                " ?, ?, ?, 'trusted', ?, ?, ?, NULL, '[]', ?)",
                (
                    evidence_id,
                    case_id,
                    observed_at,
                    created_at,
                    content_hash,
                    canonical_json(entity_keys),
                    ("误报裁决: " + reason)[:4000],
                    f"registry://fp_verdicts/{verdict_id}",
                    created_at,
                ),
            )
            for key in entity_keys:
                conn.execute(
                    "INSERT OR IGNORE INTO entities "
                    "(entity_key, entity_type, entity_value, created_at) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        key,
                        key.partition(":")[0],
                        key.partition(":")[2],
                        created_at,
                    ),
                )
                conn.execute(
                    "INSERT INTO evidence_entities (evidence_id, entity_key) "
                    "VALUES (?, ?)",
                    (evidence_id, key),
                )
            append_audit(
                conn,
                case_id,
                trace_id,
                VERDICT_ACTOR,
                "fp.evidence_added",
                {
                    "evidence_id": evidence_id,
                    "verdict_id": verdict_id,
                    "source_type": "analyst_verdict",
                    "content_hash": content_hash,
                },
            )

        expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()
        created_at = now.isoformat()
        conn.execute(
            "INSERT INTO fp_verdicts "
            "(verdict_id, case_id, action_id, approval_id, fingerprint_hash, "
            " fingerprint, entity_keys, rule_id, reason, approver, evidence_id, "
            " expires_at, created_at, revoked_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
            (
                verdict_id,
                case_id,
                action_id,
                approval_id,
                fingerprint_hash,
                canonical_json(material),
                canonical_json(entity_keys),
                material["rule_id"],
                reason[:2000],
                approver,
                evidence_id,
                expires_at,
                created_at,
            ),
        )
        append_audit(
            conn,
            case_id,
            trace_id,
            approver,
            "fp.verdict_registered",
            {
                "verdict_id": verdict_id,
                "case_id": case_id,
                "action_id": action_id,
                "approval_id": approval_id,
                "fingerprint_hash": fingerprint_hash,
                "expires_at": expires_at,
            },
        )
        row = conn.execute(
            "SELECT * FROM fp_verdicts WHERE verdict_id = ?", (verdict_id,)
        ).fetchone()
        return {**verdict_row_dict(row), "reused": False}


def _active_verdict(
    conn: sqlite3.Connection,
    fingerprint_hash: str,
    case_id: str,
    now: datetime,
) -> sqlite3.Row | None:
    """Latest non-revoked, non-expired verdict with this fingerprint, excluding
    verdicts registered for the very same case (a case never matches itself)."""
    rows = conn.execute(
        "SELECT * FROM fp_verdicts WHERE fingerprint_hash = ? AND case_id != ? "
        "AND revoked_at IS NULL ORDER BY created_at DESC, verdict_id DESC",
        (fingerprint_hash, case_id),
    ).fetchall()
    for row in rows:
        if parse_iso(row["expires_at"]) > now:
            return row
    return None


def has_active_fp(
    conn: sqlite3.Connection, case_id: str, now: datetime | None = None
) -> bool:
    """Cheap boolean used by the propose guard: any active registry verdict
    whose fingerprint matches this case (registered from another case)."""
    now = _require_aware_now(now)
    fp = fingerprint_of(conn, case_id)
    if fp is None:
        return False
    return _active_verdict(conn, fp[0], case_id, now) is not None


# Readability alias for call sites.
active_hit = has_active_fp


def match_fingerprint(
    conn: sqlite3.Connection, case_id: str, now: datetime | None = None
) -> dict[str, Any]:
    """Fingerprint lookup for one case (no claim creation, no side effects)."""
    now = _require_aware_now(now)
    fp = fingerprint_of(conn, case_id)
    if fp is None:
        return {"hit": False}
    fingerprint_hash, _material = fp
    row = _active_verdict(conn, fingerprint_hash, case_id, now)
    if row is None:
        return {"hit": False, "fingerprint_hash": fingerprint_hash}
    return {
        "hit": True,
        "verdict_id": row["verdict_id"],
        "fingerprint_hash": fingerprint_hash,
    }


def _ensure_case_evidence(
    conn: sqlite3.Connection,
    case_id: str,
    verdict: sqlite3.Row,
    trace_id: str,
) -> tuple[str, str]:
    """Attach (idempotently) the verdict evidence into ``case_id``.

    The verdict evidence physically lives in the registration case; a hit in
    another case needs its own evidence row so CEV referential checks hold
    (linked evidence must belong to the claim's case).  The content_hash is
    identical to the registration payload, so per-case dedup keeps repeats cheap.
    """
    source = conn.execute(
        "SELECT * FROM evidence WHERE evidence_id = ?", (verdict["evidence_id"],)
    ).fetchone()
    if source is None:
        raise FPRegistryError(f"verdict evidence missing: {verdict['evidence_id']}")
    content_hash = str(source["content_hash"])
    existing = conn.execute(
        "SELECT evidence_id FROM evidence WHERE case_id = ? AND content_hash = ?",
        (case_id, content_hash),
    ).fetchone()
    if existing is not None:
        return str(existing["evidence_id"]), str(source["observed_at"])

    evidence_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"soc-agent:{case_id}:fp_evidence:{verdict['verdict_id']}",
        )
    )
    created_at = now_iso()
    conn.execute(
        "INSERT INTO evidence "
        "(evidence_id, case_id, source_type, source_group, source, observed_at, "
        " collected_at, content_hash, trust, entity_refs, summary, raw_ref, "
        " tool_call_id, derived_from, created_at) "
        "VALUES (?, ?, 'analyst_verdict', 'analyst', 'human:approver', ?, ?, ?, "
        " 'trusted', ?, ?, ?, NULL, '[]', ?)",
        (
            evidence_id,
            case_id,
            source["observed_at"],
            created_at,
            content_hash,
            str(source["entity_refs"]),
            str(source["summary"]),
            f"registry://fp_verdicts/{verdict['verdict_id']}",
            created_at,
        ),
    )
    for key in _json(str(source["entity_refs"]), []):
        conn.execute(
            "INSERT OR IGNORE INTO entities "
            "(entity_key, entity_type, entity_value, created_at) "
            "VALUES (?, ?, ?, ?)",
            (key, key.partition(":")[0], key.partition(":")[2], created_at),
        )
        conn.execute(
            "INSERT OR IGNORE INTO evidence_entities (evidence_id, entity_key) "
            "VALUES (?, ?)",
            (evidence_id, key),
        )
    append_audit(
        conn,
        case_id,
        trace_id,
        VERDICT_ACTOR,
        "fp.evidence_linked",
        {
            "evidence_id": evidence_id,
            "verdict_id": verdict["verdict_id"],
            "content_hash": content_hash,
        },
    )
    return evidence_id, str(source["observed_at"])


def _valid_claim_link(
    conn: sqlite3.Connection, case_id: str, now: datetime
) -> dict[str, str] | None:
    """Return a still-valid fp_claims link (claim + verdict) for this case."""
    rows = conn.execute(
        "SELECT f.claim_id, f.verdict_id, v.revoked_at, v.expires_at "
        "FROM fp_claims f JOIN fp_verdicts v ON v.verdict_id = f.verdict_id "
        "WHERE f.case_id = ? ORDER BY f.created_at DESC",
        (case_id,),
    ).fetchall()
    for row in rows:
        if row["revoked_at"] is not None:
            continue
        if parse_iso(row["expires_at"]) <= now:
            continue
        return {"claim_id": str(row["claim_id"]), "verdict_id": str(row["verdict_id"])}
    return None


def check_case(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str = "w5",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Materialize a registry hit as CEV evidence for this case (idempotent).

    - hit + no claim yet: evidence link + ``observation`` claim + fp_claims row
      + ``cev.verify_claim``; audits ``fp.claim_created`` and ``fp.check``.
    - hit + existing valid claim: reuse (no new rows); audit ``fp.check`` with
      ``reused: true``.
    - no hit: audit ``fp.check`` with ``hit: false``; no claim is created.
    A revocation or TTL expiry turns any further check into ``hit: false``.
    """
    now = _require_aware_now(now)
    case_row = conn.execute(
        "SELECT 1 FROM cases WHERE id = ?", (case_id,)
    ).fetchone()
    if case_row is None:
        raise FPRegistryError(f"case not found: {case_id}")

    with _transaction(conn):
        existing = _valid_claim_link(conn, case_id, now)
        if existing is not None:
            claim_row = conn.execute(
                "SELECT * FROM claims WHERE claim_id = ?", (existing["claim_id"],)
            ).fetchone()
            append_audit(
                conn,
                case_id,
                trace_id,
                VERDICT_ACTOR,
                "fp.check",
                {"hit": True, "reused": True, "claim_id": existing["claim_id"]},
            )
            return {
                "hit": True,
                "verdict_id": existing["verdict_id"],
                "claim": {
                    "claim_id": existing["claim_id"],
                    "status": str(claim_row["status"]),
                    "reused": True,
                },
            }

        fp = fingerprint_of(conn, case_id)
        if fp is None:
            append_audit(
                conn, case_id, trace_id, VERDICT_ACTOR, "fp.check", {"hit": False}
            )
            return {"hit": False}
        fingerprint_hash, _material = fp
        verdict = _active_verdict(conn, fingerprint_hash, case_id, now)
        if verdict is None:
            append_audit(
                conn, case_id, trace_id, VERDICT_ACTOR, "fp.check", {"hit": False}
            )
            return {"hit": False, "fingerprint_hash": fingerprint_hash}

        entity_keys = _json(str(verdict["entity_keys"]), [])
        evidence_id, not_before = _ensure_case_evidence(
            conn, case_id, verdict, trace_id
        )
        claim_created_at = now_iso()
        claim_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"soc-agent:{case_id}:claim:fp:{verdict['verdict_id']}",
            )
        )
        conn.execute(
            "INSERT INTO claims "
            "(claim_id, case_id, claim_type, text, status, confidence, "
            " created_by, created_at, verified_at, verifier_notes) "
            "VALUES (?, ?, 'observation', ?, 'proposed', ?, ?, ?, NULL, NULL)",
            (
                claim_id,
                case_id,
                (
                    f"已知误报命中（指纹 {fingerprint_hash[:19]}，"
                    f"裁决有效至 {verdict['expires_at']}）"
                ),
                0.9,
                "service:fp_registry",
                claim_created_at,
            ),
        )
        for key in entity_keys:
            conn.execute(
                "INSERT OR IGNORE INTO entities "
                "(entity_key, entity_type, entity_value, created_at) "
                "VALUES (?, ?, ?, ?)",
                (
                    key,
                    key.partition(":")[0],
                    key.partition(":")[2],
                    claim_created_at,
                ),
            )
            conn.execute(
                "INSERT OR IGNORE INTO claim_entities (claim_id, entity_key) "
                "VALUES (?, ?)",
                (claim_id, key),
            )
        conn.execute(
            "INSERT INTO claim_time_windows (claim_id, not_before, not_after) "
            "VALUES (?, ?, ?)",
            (claim_id, not_before, now.isoformat()),
        )
        conn.execute(
            "INSERT INTO claim_evidence "
            "(claim_id, evidence_id, relation, created_at) "
            "VALUES (?, ?, 'supports', ?)",
            (claim_id, evidence_id, claim_created_at),
        )
        conn.execute(
            "INSERT INTO fp_claims (claim_id, case_id, verdict_id, created_at) "
            "VALUES (?, ?, ?, ?)",
            (claim_id, case_id, verdict["verdict_id"], claim_created_at),
        )
        append_audit(
            conn,
            case_id,
            trace_id,
            VERDICT_ACTOR,
            "fp.claim_created",
            {
                "claim_id": claim_id,
                "verdict_id": verdict["verdict_id"],
                "fingerprint_hash": fingerprint_hash,
            },
        )
        cev.verify_claim(conn, claim_id, trace_id)
        claim_row = conn.execute(
            "SELECT * FROM claims WHERE claim_id = ?", (claim_id,)
        ).fetchone()
        status = str(claim_row["status"])
        append_audit(
            conn,
            case_id,
            trace_id,
            VERDICT_ACTOR,
            "fp.check",
            {"hit": True, "reused": False, "claim_id": claim_id, "status": status},
        )
        return {
            "hit": True,
            "verdict_id": verdict["verdict_id"],
            "fingerprint_hash": fingerprint_hash,
            "claim": {"claim_id": claim_id, "status": status},
        }


def revoke(
    conn: sqlite3.Connection,
    verdict_id: str,
    approver: str,
    reason: str,
    trace_id: str = "w5",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Revoke one verdict (approver-only upstream).  Idempotent."""
    approver = str(approver).strip()
    if not approver:
        raise FPRegistryError("approver is required")
    reason = str(reason).strip()
    if not reason or len(reason) > 2000:
        raise FPRegistryError("reason must be 1..2000 characters")
    now = _require_aware_now(now)
    with _transaction(conn):
        row = conn.execute(
            "SELECT * FROM fp_verdicts WHERE verdict_id = ?", (verdict_id,)
        ).fetchone()
        if row is None:
            raise FPVerdictNotFound(f"verdict not found: {verdict_id}")
        if row["revoked_at"] is None:
            conn.execute(
                "UPDATE fp_verdicts SET revoked_at = ? WHERE verdict_id = ? "
                "AND revoked_at IS NULL",
                (now.isoformat(), verdict_id),
            )
            append_audit(
                conn,
                str(row["case_id"]),
                trace_id,
                approver,
                "fp.verdict_revoked",
                {"verdict_id": verdict_id, "reason": reason[:2000]},
            )
        fresh = conn.execute(
            "SELECT * FROM fp_verdicts WHERE verdict_id = ?", (verdict_id,)
        ).fetchone()
        return {**verdict_row_dict(fresh), "reused": row["revoked_at"] is not None}
