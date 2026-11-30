"""Read-model serializers for the local SOC-Agent HTTP app.

The wire shapes follow ``openapi.yaml`` and ``schemas/*.schema.json``.  The
SQLite mirror stores a few JSON columns as text; this module is the single
boundary that converts them back into JSON values.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from .actions import action_dict, list_actions
from .server import (
    ZERO_HASH,
    canonical_json,
    case_dict,
    now_iso,
    verify_chain,
)

REPORT_VERSION = "0.3.0-local"


def _json(value: str | None, default: Any) -> Any:
    if value is None or value == "":
        return default
    return json.loads(value)


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return (
        conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        ).fetchone()
        is not None
    )


def evidence_dict(row: sqlite3.Row) -> dict[str, Any]:
    item: dict[str, Any] = {
        "evidence_id": row["evidence_id"],
        "case_id": row["case_id"],
        "source_type": row["source_type"],
        "source_group": row["source_group"],
        "source": row["source"],
        "observed_at": row["observed_at"],
        "collected_at": row["collected_at"],
        "content_hash": row["content_hash"],
        "trust": row["trust"],
        "entity_refs": _json(row["entity_refs"], []),
        "summary": row["summary"],
        "derived_from": _json(row["derived_from"], []),
    }
    if row["raw_ref"]:
        item["raw_ref"] = row["raw_ref"]
    if row["tool_call_id"]:
        item["tool_call_id"] = row["tool_call_id"]
    return item


def claim_dict(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    links = conn.execute(
        "SELECT evidence_id, relation FROM claim_evidence WHERE claim_id = ? "
        "ORDER BY relation, evidence_id",
        (row["claim_id"],),
    ).fetchall()
    evidence_ids = [link["evidence_id"] for link in links if link["relation"] == "supports"]
    counter_ids = [
        link["evidence_id"] for link in links if link["relation"] == "contradicts"
    ]
    item: dict[str, Any] = {
        "claim_id": row["claim_id"],
        "case_id": row["case_id"],
        "claim_type": row["claim_type"],
        "text": row["text"],
        "status": row["status"],
        "confidence": float(row["confidence"]),
        "evidence_ids": evidence_ids,
        "counter_evidence_ids": counter_ids,
        "created_by": row["created_by"],
        "created_at": row["created_at"],
    }
    if row["verified_at"]:
        item["verified_at"] = row["verified_at"]
    if row["verifier_notes"]:
        item["verifier_notes"] = row["verifier_notes"]
    return item


def action_public(item: dict[str, Any]) -> dict[str, Any]:
    """Strip internal fields and null optional fields from an action row."""
    public = {
        "action_id": item["action_id"],
        "case_id": item["case_id"],
        "claim_id": item["claim_id"],
        "action_type": item["action_type"],
        "risk_tier": item["risk_tier"],
        "target": item["target"],
        "params": item["params"],
        "status": item["status"],
        "requested_by": item["requested_by"],
        "idempotency_key": item["idempotency_key"],
        "evidence_snapshot_hash": item["evidence_snapshot_hash"],
        "created_at": item["created_at"],
        "updated_at": item["updated_at"],
    }
    for key in ("rollback_plan", "dry_run", "executed_at", "rolled_back_at", "error"):
        if item.get(key) is not None:
            public[key] = item[key]
    if item.get("status") == "blocked_by_policy":
        reason = (item.get("policy") or {}).get("reason")
        if reason:
            public["error"] = str(reason)
    approval = item.get("approval")
    if isinstance(approval, dict):
        clean_approval = {key: value for key, value in approval.items() if value is not None}
        if clean_approval:
            public["approval"] = clean_approval
    if item.get("false_positive_verdict_id"):
        public["false_positive_verdict_id"] = item["false_positive_verdict_id"]
    return public


def case_detail(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    item = case_dict(conn, row)
    if _table_exists(conn, "claims"):
        claim_rows = conn.execute(
            "SELECT * FROM claims WHERE case_id = ? ORDER BY created_at, claim_id",
            (row["id"],),
        ).fetchall()
        item["claims"] = [claim_dict(conn, claim) for claim in claim_rows]
    else:
        item["claims"] = []
    if _table_exists(conn, "actions"):
        item["actions"] = [
            action_public(action)
            for action in list_actions(conn, row["id"])
        ]
    else:
        item["actions"] = []
    return item


def audit_items(conn: sqlite3.Connection, case_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq ASC",
        (case_id,),
    ).fetchall()
    return [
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


def _first_broken_seq(rows: list[sqlite3.Row]) -> int | None:
    prev = ZERO_HASH
    expected_seq = 1
    for row in rows:
        if int(row["event_seq"]) != expected_seq:
            return expected_seq
        if str(row["prev_hash"]) != prev:
            return expected_seq
        event = {
            "event_id": row["event_id"],
            "trace_id": row["trace_id"],
            "case_id": row["case_id"],
            "event_seq": int(row["event_seq"]),
            "actor": row["actor"],
            "event_type": row["event_type"],
            "occurred_at": row["occurred_at"],
            "payload": json.loads(row["payload"]),
        }
        expected_hash = hashlib.sha256(
            (prev + canonical_json(event)).encode("utf-8")
        ).hexdigest()
        if expected_hash != row["event_hash"]:
            return expected_seq
        prev = str(row["event_hash"])
        expected_seq += 1
    return None


def audit_verification(conn: sqlite3.Connection, case_id: str) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT * FROM audit_events WHERE case_id = ? ORDER BY event_seq ASC",
        (case_id,),
    ).fetchall()
    valid = verify_chain(rows)
    return {
        "valid": valid,
        "event_count": len(rows),
        "head_hash": str(rows[-1]["event_hash"]) if rows else ZERO_HASH,
        "checked_at": now_iso(),
        "first_broken_seq": None if valid else _first_broken_seq(rows),
    }


def _node(
    nodes: dict[str, dict[str, Any]],
    node_id: str,
    node_type: str,
    label: str,
    properties: dict[str, Any],
) -> None:
    nodes.setdefault(
        node_id,
        {
            "id": node_id,
            "type": node_type,
            "label": label[:160],
            "properties": properties,
        },
    )


def _edge(
    edges: dict[str, dict[str, Any]],
    edge_type: str,
    source: str,
    target: str,
    properties: dict[str, Any] | None = None,
) -> None:
    edge_id = f"edge:{edge_type}:{source}:{target}"
    edges.setdefault(
        edge_id,
        {
            "id": edge_id,
            "type": edge_type,
            "source": source,
            "target": target,
            "properties": properties or {},
        },
    )


def case_graph(conn: sqlite3.Connection, case_row: sqlite3.Row) -> dict[str, Any]:
    case_id = case_row["id"]
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[str, dict[str, Any]] = {}
    case_node = f"case:{case_id}"
    _node(
        nodes,
        case_node,
        "case",
        case_row["title"],
        {
            "case_id": case_id,
            "status": case_row["status"],
            "severity": case_row["severity"],
            "scenario_id": case_row["scenario_id"],
        },
    )

    entity_cache: dict[str, dict[str, Any]] = {}
    if _table_exists(conn, "entities"):
        for row in conn.execute("SELECT * FROM entities ORDER BY entity_key").fetchall():
            entity_cache[row["entity_key"]] = {
                "entity_key": row["entity_key"],
                "type": row["entity_type"],
                "value": row["entity_value"],
            }

    if _table_exists(conn, "evidence"):
        for row in conn.execute(
            "SELECT * FROM evidence WHERE case_id = ? ORDER BY observed_at, evidence_id",
            (case_id,),
        ).fetchall():
            evidence_node = f"evidence:{row['evidence_id']}"
            _node(
                nodes,
                evidence_node,
                "evidence",
                row["summary"],
                {
                    "evidence_id": row["evidence_id"],
                    "source": row["source"],
                    "source_type": row["source_type"],
                    "trust": row["trust"],
                    "observed_at": row["observed_at"],
                },
            )
            _edge(edges, "contains", case_node, evidence_node)
            for entity_key in _json(row["entity_refs"], []):
                entity_node = f"entity:{entity_key}"
                details = entity_cache.get(
                    entity_key,
                    {"entity_key": entity_key, "type": "other", "value": entity_key},
                )
                _node(nodes, entity_node, "entity", details["value"], details)
                _edge(edges, "mentions", evidence_node, entity_node)

    claim_cache: dict[str, str] = {}
    if _table_exists(conn, "claims"):
        for row in conn.execute(
            "SELECT * FROM claims WHERE case_id = ? ORDER BY created_at, claim_id",
            (case_id,),
        ).fetchall():
            claim_node = f"claim:{row['claim_id']}"
            claim_cache[row["claim_id"]] = claim_node
            _node(
                nodes,
                claim_node,
                "claim",
                row["text"],
                {
                    "claim_id": row["claim_id"],
                    "claim_type": row["claim_type"],
                    "status": row["status"],
                    "confidence": float(row["confidence"]),
                },
            )
            _edge(edges, "about", claim_node, case_node)
            for link in conn.execute(
                "SELECT evidence_id, relation FROM claim_evidence WHERE claim_id = ?",
                (row["claim_id"],),
            ).fetchall():
                evidence_node = f"evidence:{link['evidence_id']}"
                if evidence_node in nodes:
                    _edge(edges, link["relation"], claim_node, evidence_node)
            for link in conn.execute(
                "SELECT entity_key FROM claim_entities WHERE claim_id = ?",
                (row["claim_id"],),
            ).fetchall():
                entity_key = link["entity_key"]
                entity_node = f"entity:{entity_key}"
                details = entity_cache.get(
                    entity_key,
                    {"entity_key": entity_key, "type": "other", "value": entity_key},
                )
                _node(nodes, entity_node, "entity", details["value"], details)
                _edge(edges, "claim_about", claim_node, entity_node)

    if _table_exists(conn, "actions"):
        for row in conn.execute(
            "SELECT * FROM actions WHERE case_id = ? ORDER BY created_at, action_id",
            (case_id,),
        ).fetchall():
            action_node = f"action:{row['action_id']}"
            target = _json(row["target"], {})
            _node(
                nodes,
                action_node,
                "action",
                row["action_type"],
                {
                    "action_id": row["action_id"],
                    "action_type": row["action_type"],
                    "risk_tier": row["risk_tier"],
                    "status": row["status"],
                    "requested_by": row["requested_by"],
                },
            )
            claim_node = claim_cache.get(row["claim_id"])
            if claim_node:
                _edge(edges, "justified_by", action_node, claim_node)
            if target.get("type") and target.get("value"):
                entity_key = f"{target['type']}:{str(target['value']).strip().lower()}"
                entity_node = f"entity:{entity_key}"
                details = entity_cache.get(
                    entity_key,
                    {
                        "entity_key": entity_key,
                        "type": target["type"],
                        "value": target["value"],
                    },
                )
                _node(nodes, entity_node, "entity", details["value"], details)
                _edge(edges, "targets", action_node, entity_node)

    return {
        "nodes": sorted(nodes.values(), key=lambda node: (node["type"], node["id"])),
        "edges": sorted(edges.values(), key=lambda edge: edge["id"]),
    }


def _claim_source_groups(claim: sqlite3.Row) -> list[str]:
    try:
        notes = json.loads(claim["verifier_notes"] or "{}")
    except (TypeError, ValueError):
        return []
    if not isinstance(notes, dict):
        return []
    groups = notes.get("source_groups", [])
    if not isinstance(groups, list):
        return []
    return sorted(str(group) for group in groups)


def _investigation_section(
    conn: sqlite3.Connection, case_id: str
) -> dict[str, Any]:
    """Build the audit-derived investigation report section.

    The section is derived only from ``investigate.started`` /
    ``investigate.finished`` audit events so it survives restarts and cannot
    drift from the append-only audit chain.
    """

    rows = conn.execute(
        "SELECT * FROM audit_events WHERE case_id = ? "
        "AND event_type IN ('investigate.started', 'investigate.finished') "
        "ORDER BY event_seq ASC",
        (case_id,),
    ).fetchall()
    started: list[dict[str, Any]] = []
    finished: dict[str, dict[str, Any]] = {}
    for row in rows:
        payload = json.loads(row["payload"])
        item = {
            "trace_id": row["trace_id"],
            "actor": row["actor"],
            "occurred_at": row["occurred_at"],
            "payload": payload,
        }
        if row["event_type"] == "investigate.started":
            started.append(item)
        else:
            finished.setdefault(str(row["trace_id"]), item)

    investigations: list[dict[str, Any]] = []
    for start in started:
        payload = start["payload"]
        item: dict[str, Any] = {
            "trace_id": start["trace_id"],
            "actor": start["actor"],
            "started_at": start["occurred_at"],
            "sources": payload.get("sources", []),
            "window": payload.get("window"),
            "entity_count": payload.get("entity_count"),
            "ok": None,
        }
        finish = finished.get(str(start["trace_id"]))
        if finish is not None:
            finish_payload = finish["payload"]
            item.update(
                {
                    "finished_at": finish["occurred_at"],
                    "ok": finish_payload.get("ok"),
                    "evidence_added": finish_payload.get("evidence_added", 0),
                    "links_added": finish_payload.get("links_added", 0),
                    "claims_status": finish_payload.get("claims_status", {}),
                }
            )
            if finish_payload.get("failure_reason"):
                item["failure_reason"] = finish_payload["failure_reason"]
        investigations.append(item)

    claim_rows = conn.execute(
        "SELECT * FROM claims WHERE case_id = ? ORDER BY created_at, claim_id",
        (case_id,),
    ).fetchall()
    claims = [
        {
            "claim_id": row["claim_id"],
            "claim_type": row["claim_type"],
            "text": row["text"][:120],
            "status": row["status"],
            "source_groups": _claim_source_groups(row),
        }
        for row in claim_rows
    ]
    return {
        "count": len(investigations),
        "items": investigations,
        "claims": claims,
    }


def case_report(conn: sqlite3.Connection, case_row: sqlite3.Row) -> dict[str, Any]:
    case_id = case_row["id"]
    detail = case_detail(conn, case_row)
    evidence = (
        [
            evidence_dict(row)
            for row in conn.execute(
                "SELECT * FROM evidence WHERE case_id = ? "
                "ORDER BY observed_at, evidence_id",
                (case_id,),
            ).fetchall()
        ]
        if _table_exists(conn, "evidence")
        else []
    )
    claims = detail.get("claims", [])
    actions = detail.get("actions", [])
    audit = audit_verification(conn, case_id)
    report: dict[str, Any] = {
        "case": detail,
        "evidence": evidence,
        "claims": claims,
        "actions": actions,
        "audit": {
            "event_count": audit["event_count"],
            "head_hash": audit["head_hash"],
            "chain_valid": audit["valid"],
        },
        "generated_at": now_iso(),
        "version": REPORT_VERSION,
    }
    investigations = _investigation_section(conn, case_id)
    if investigations["count"]:
        report["investigations"] = investigations
    return report


def _md(value: object) -> str:
    return str(value).replace("\n", " ").replace("|", "\\|")


def case_report_markdown(report: dict[str, Any]) -> str:
    """Render the operational report as Markdown without adding analysis prose."""
    case = report["case"]
    lines = [
        f"# Case {case['case_id']}",
        "",
        f"- Title: {_md(case['title'])}",
        f"- Status: {case['status']}",
        f"- Severity: {case['severity']}",
        f"- State version: {case['state_version']}",
        f"- Scenario: {_md(case.get('scenario_id', '-'))}",
        f"- Evidence snapshot: {case.get('evidence_snapshot_hash', '-')}",
        f"- Created: {case['created_at']}",
        f"- Updated: {case['updated_at']}",
    ]
    if case.get("resolution"):
        lines.append(f"- Resolution: {case['resolution']}")
    if case.get("closed_at"):
        lines.append(f"- Closed: {case['closed_at']}")

    lines.extend(["", "## Claims", ""])
    if not report["claims"]:
        lines.append("No claims.")
    for claim in report["claims"]:
        lines.append(
            f"- `{claim['claim_id']}` [{claim['status']}] "
            f"{claim['claim_type']}: {_md(claim['text'])} "
            f"(supports={len(claim['evidence_ids'])}, "
            f"contradicts={len(claim['counter_evidence_ids'])})"
        )

    lines.extend(["", "## Actions", ""])
    if not report["actions"]:
        lines.append("No actions.")
    for action in report["actions"]:
        lines.append(
            f"- `{action['action_id']}` {action['action_type']} "
            f"{action['risk_tier']} -> {action['status']} "
            f"target={_md(action['target']['type'] + ':' + action['target']['value'])}"
        )

    lines.extend(["", "## Evidence", ""])
    if not report["evidence"]:
        lines.append("No evidence.")
    for evidence in report["evidence"]:
        lines.append(
            f"- `{evidence['evidence_id']}` {evidence['source_type']}/"
            f"{evidence['source_group']} trust={evidence['trust']} "
            f"observed={evidence['observed_at']}: {_md(evidence['summary'])}"
        )

    investigations = report.get("investigations")
    if investigations:
        lines.extend(["", "## 调查与取证", ""])
        lines.append(f"- Investigations: {investigations['count']}")
        for item in investigations["items"]:
            window = item.get("window") or {}
            lines.append(
                f"- `{item['trace_id']}` actor={_md(item['actor'])} "
                f"ok={str(item['ok']).lower()} "
                f"sources={','.join(item.get('sources') or []) or '-'} "
                f"window={window.get('from', '-')}..{window.get('to', '-')} "
                f"entities={item.get('entity_count', 0)} "
                f"evidence_added={item.get('evidence_added', 0)} "
                f"links_added={item.get('links_added', 0)}"
            )
            if item.get("failure_reason"):
                lines.append(f"  - failure: {_md(item['failure_reason'])}")
        lines.extend(
            [
                "",
                "| Claim type | Text | Status | Source groups |",
                "| --- | --- | --- | --- |",
            ]
        )
        for claim in investigations["claims"]:
            lines.append(
                f"| {_md(claim['claim_type'])} | {_md(claim['text'])} | "
                f"{claim['status']} | {_md(', '.join(claim['source_groups']) or '-')} |"
            )

    audit = report["audit"]
    lines.extend(
        [
            "",
            "## Audit",
            "",
            f"- Events: {audit['event_count']}",
            f"- Chain valid: {str(audit['chain_valid']).lower()}",
            f"- Head hash: {audit['head_hash']}",
            f"- Generated: {report['generated_at']}",
            f"- Report version: {report['version']}",
            "",
        ]
    )
    return "\n".join(lines)
