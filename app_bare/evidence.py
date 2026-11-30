"""Evidence-model evidence and claim persistence.

This module deliberately uses only the Python standard library and SQLite.
PostgreSQL/Neo4j remain the production target; the SQLite schema is a
dependency-free mirror used for the evidence-model single-scenario replay.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .server import (
    BASE_DIR,
    append_audit,
    canonical_json,
    connect,
    init_db,
    now_iso,
)

EVIDENCE_SCHEMA_PATH = BASE_DIR / "db" / "sqlite" / "002_evidence.sql"

SOURCE_GROUP_BY_TYPE = {
    "alert": "alert",
    "edr": "edr",
    "ndr": "ndr",
    "waf": "waf",
    "identity": "identity",
    "asset": "asset",
    "threat_intel": "threat_intel",
    "sandbox": "sandbox",
    "ticket": "ticket",
    "knowledge": "knowledge",
    "other": "other",
    "analyst_verdict": "analyst",
}


def parse_iso(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"timestamp lacks timezone: {value}")
    return dt.astimezone(timezone.utc)


def entity_key(entity_type: str, value: str) -> str:
    return f"{entity_type}:{value.strip().lower()}"


def entity_dict(key: str) -> dict[str, str]:
    entity_type, _, value = key.partition(":")
    return {"entity_key": key, "type": entity_type, "value": value}


def open_w3_db(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Initialize local bare-metal + evidence-model schemas and return a SQLite connection."""
    init_db(db_path)
    conn = connect(db_path)
    init_evidence_schema(conn)
    return conn


def init_evidence_schema(conn: sqlite3.Connection) -> None:
    if getattr(conn, "is_postgres", False):
        return
    if not EVIDENCE_SCHEMA_PATH.exists():
        raise RuntimeError(f"schema not found: {EVIDENCE_SCHEMA_PATH}")
    conn.executescript(EVIDENCE_SCHEMA_PATH.read_text(encoding="utf-8"))


def add_entities(
    conn: sqlite3.Connection,
    entities: list[dict[str, Any]],
    created_at: str,
) -> list[str]:
    keys: list[str] = []
    for entity in entities:
        entity_type = entity["type"]
        value = entity["value"]
        key = entity_key(entity_type, value)
        conn.execute(
            "INSERT OR IGNORE INTO entities "
            "(entity_key, entity_type, entity_value, created_at) "
            "VALUES (?, ?, ?, ?)",
            (key, entity_type, value.strip(), created_at),
        )
        keys.append(key)
    return sorted(set(keys))


def add_evidence_from_alert(
    conn: sqlite3.Connection,
    case_id: str,
    alert: dict[str, Any],
    trace_id: str = "scenario",
    collected_at: str | None = None,
) -> str:
    """Convert one normalized local bare-metal alert into one Evidence record."""
    evidence_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"soc-agent:{case_id}:alert:{alert['alert_id']}",
        )
    )
    content_hash = "sha256:" + hashlib.sha256(
        canonical_json(alert).encode("utf-8")
    ).hexdigest()
    collected_at = collected_at or now_iso()
    created_at = now_iso()
    entity_keys = add_entities(conn, alert["entities"], created_at)
    summary = alert["title"]
    if alert.get("description"):
        summary = f"{summary}: {alert['description']}"
    summary = summary[:4000]

    existing = conn.execute(
        "SELECT evidence_id FROM evidence WHERE case_id = ? AND content_hash = ?",
        (case_id, content_hash),
    ).fetchone()
    if existing is not None:
        return str(existing["evidence_id"])

    conn.execute(
        "INSERT INTO evidence "
        "(evidence_id, case_id, source_type, source_group, source, observed_at, "
        " collected_at, content_hash, trust, entity_refs, summary, raw_ref, "
        " tool_call_id, derived_from, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, '[]', ?)",
        (
            evidence_id,
            case_id,
            alert["source_type"],
            SOURCE_GROUP_BY_TYPE[alert["source_type"]],
            alert["source"],
            alert["observed_at"],
            collected_at,
            content_hash,
            alert.get("taint", "untrusted"),
            canonical_json(entity_keys),
            summary,
            alert.get("raw_ref"),
            created_at,
        ),
    )
    for key in entity_keys:
        conn.execute(
            "INSERT INTO evidence_entities (evidence_id, entity_key) VALUES (?, ?)",
            (evidence_id, key),
        )
    append_audit(
        conn,
        case_id,
        trace_id,
        "service:normalizer",
        "evidence.added",
        {
            "evidence_id": evidence_id,
            "alert_id": alert["alert_id"],
            "source_group": SOURCE_GROUP_BY_TYPE[alert["source_type"]],
            "content_hash": content_hash,
        },
    )
    return evidence_id


def add_claim(
    conn: sqlite3.Connection,
    case_id: str,
    claim_spec: dict[str, Any],
    evidence_ids_by_ref: dict[str, str],
    trace_id: str = "scenario",
) -> str:
    """Persist a scenario claim and its explicit evidence links."""
    claim_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"soc-agent:{case_id}:claim:{claim_spec['claim_key']}",
        )
    )
    created_at = claim_spec.get("created_at") or now_iso()
    conn.execute(
        "INSERT INTO claims "
        "(claim_id, case_id, claim_type, text, status, confidence, "
        " created_by, created_at, verified_at, verifier_notes) "
        "VALUES (?, ?, ?, ?, 'proposed', ?, ?, ?, NULL, NULL)",
        (
            claim_id,
            case_id,
            claim_spec["claim_type"],
            claim_spec["text"],
            float(claim_spec.get("confidence", 0.5)),
            claim_spec.get("created_by", "agent:investigator"),
            created_at,
        ),
    )
    for entity_ref in claim_spec.get("entities", []):
        entity_type, _, value = entity_ref.partition(":")
        if not entity_type or not value:
            raise ValueError(f"invalid claim entity ref: {entity_ref}")
        key = entity_key(entity_type, value)
        conn.execute(
            "INSERT OR IGNORE INTO entities "
            "(entity_key, entity_type, entity_value, created_at) "
            "VALUES (?, ?, ?, ?)",
            (key, entity_type, value, now_iso()),
        )
        conn.execute(
            "INSERT INTO claim_entities (claim_id, entity_key) VALUES (?, ?)",
            (claim_id, key),
        )
    window = claim_spec.get("time_window")
    if window:
        conn.execute(
            "INSERT INTO claim_time_windows (claim_id, not_before, not_after) "
            "VALUES (?, ?, ?)",
            (claim_id, window["not_before"], window["not_after"]),
        )
    for link in claim_spec.get("links", []):
        evidence_ref = link["evidence_ref"]
        if evidence_ref not in evidence_ids_by_ref:
            raise ValueError(f"unknown evidence ref: {evidence_ref}")
        conn.execute(
            "INSERT INTO claim_evidence "
            "(claim_id, evidence_id, relation, created_at) "
            "VALUES (?, ?, ?, ?)",
            (
                claim_id,
                evidence_ids_by_ref[evidence_ref],
                link["relation"],
                now_iso(),
            ),
        )
    append_audit(
        conn,
        case_id,
        trace_id,
        "service:planner",
        "claim.created",
        {
            "claim_id": claim_id,
            "claim_key": claim_spec["claim_key"],
            "claim_type": claim_spec["claim_type"],
            "links": len(claim_spec.get("links", [])),
        },
    )
    return claim_id


def claim_bundle(conn: sqlite3.Connection, claim_id: str) -> dict[str, Any] | None:
    claim = conn.execute("SELECT * FROM claims WHERE claim_id = ?", (claim_id,)).fetchone()
    if claim is None:
        return None

    def linked(relation: str) -> list[sqlite3.Row]:
        return conn.execute(
            "SELECT e.*, ce.relation FROM claim_evidence ce "
            "JOIN evidence e ON e.evidence_id = ce.evidence_id "
            "WHERE ce.claim_id = ? AND ce.relation = ? "
            "ORDER BY e.observed_at ASC, e.evidence_id ASC",
            (claim_id, relation),
        ).fetchall()

    entity_rows = conn.execute(
        "SELECT e.entity_key, e.entity_type, e.entity_value "
        "FROM claim_entities ce JOIN entities e ON e.entity_key = ce.entity_key "
        "WHERE ce.claim_id = ? ORDER BY e.entity_key",
        (claim_id,),
    ).fetchall()
    window = conn.execute(
        "SELECT not_before, not_after FROM claim_time_windows WHERE claim_id = ?",
        (claim_id,),
    ).fetchone()
    return {
        "claim": claim,
        "supports": linked("supports"),
        "contradicts": linked("contradicts"),
        "context": linked("context"),
        "claim_entities": entity_rows,
        "time_window": window,
    }


def evidence_snapshot(conn: sqlite3.Connection, case_id: str) -> str:
    rows = conn.execute(
        "SELECT content_hash FROM evidence WHERE case_id = ? ORDER BY content_hash",
        (case_id,),
    ).fetchall()
    material = "\n".join(str(row["content_hash"]) for row in rows)
    return "sha256:" + hashlib.sha256(material.encode("utf-8")).hexdigest()


def update_case_snapshot(conn: sqlite3.Connection, case_id: str, trace_id: str) -> str:
    snapshot = evidence_snapshot(conn, case_id)
    conn.execute(
        "UPDATE cases SET evidence_snapshot_hash = ?, updated_at = ? WHERE id = ?",
        (snapshot, now_iso(), case_id),
    )
    append_audit(
        conn,
        case_id,
        trace_id,
        "service:case",
        "case.evidence_snapshot_updated",
        {
            "evidence_snapshot_hash": snapshot,
            "evidence_count": conn.execute(
                "SELECT COUNT(*) AS n FROM evidence WHERE case_id = ?", (case_id,)
            ).fetchone()["n"],
        },
    )
    return snapshot


def decode_entity_refs(row: sqlite3.Row) -> list[str]:
    return json.loads(row["entity_refs"])
