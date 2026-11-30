"""Neo4j graph projection for the target stack.

PostgreSQL remains the fact source.  The graph is a rebuildable projection:
every case mutation calls :meth:`sync_case`, and an admin endpoint can rebuild
all cases from PostgreSQL.  ``/graph`` prefers Neo4j and returns 503 when the
projection is unavailable, matching the deployment design.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Iterable

from app_bare import api_views
from app_bare import server as core

from ..config import Settings

logger = logging.getLogger("soc_agent.w6.graph")

BASE_DIR = Path(__file__).resolve().parents[2]
CONSTRAINTS_PATH = BASE_DIR / "db" / "neo4j" / "001_constraints.cypher"

LABELS = {
    "case": "Case",
    "alert": "Alert",
    "evidence": "Evidence",
    "claim": "Claim",
    "entity": "Entity",
    "action": "Action",
}
KEYS = {
    "case": "case_id",
    "alert": "alert_id",
    "evidence": "evidence_id",
    "claim": "claim_id",
    "entity": "entity_key",
    "action": "action_id",
}
RELATIONSHIPS = {
    "contains": "CONTAINS",
    "mentions": "MENTIONS",
    "about": "ABOUT",
    "supports": "SUPPORTS",
    "refutes": "REFUTES",
    "justified_by": "JUSTIFIED_BY",
    "targets": "TARGETS",
    "claim_about": "CLAIM_ABOUT",
    "has_alert": "HAS_ALERT",
}
INTERNAL_KEYS = {"case_ids", "case_id", "node_id", "type", "label", "edge_type"}


class GraphUnavailable(RuntimeError):
    pass


def _safe_label(node_type: str) -> str:
    return LABELS.get(node_type, "GraphNode")


def _safe_relationship(edge_type: str) -> str:
    return RELATIONSHIPS.get(edge_type, "RELATED")


def _node_key(node_type: str, node_id: str) -> tuple[str, str]:
    prefix = f"{node_type}:"
    value = node_id[len(prefix) :] if node_id.startswith(prefix) else node_id
    return KEYS.get(node_type, "node_id"), value


class GraphStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._driver: Any = None

    @property
    def enabled(self) -> bool:
        return self.settings.neo4j_enabled

    def connect(self) -> Any:
        if not self.enabled:
            return None
        if self._driver is not None:
            return self._driver
        try:
            from neo4j import GraphDatabase
        except ImportError as exc:  # pragma: no cover - depends on image
            raise GraphUnavailable("neo4j driver is not installed") from exc
        try:
            self._driver = GraphDatabase.driver(
                self.settings.neo4j_uri,
                auth=(
                    self.settings.neo4j_user,
                    self.settings.neo4j_password,
                ),
            )
            self._driver.verify_connectivity()
        except Exception as exc:  # pragma: no cover - depends on server
            self._driver = None
            raise GraphUnavailable(str(exc)) from exc
        return self._driver

    def close(self) -> None:
        if self._driver is not None:
            self._driver.close()
            self._driver = None

    def init_constraints(self) -> None:
        driver = self.connect()
        if driver is None:
            return
        if not CONSTRAINTS_PATH.exists():
            raise GraphUnavailable(f"constraint file not found: {CONSTRAINTS_PATH}")
        statements = _split_cypher(CONSTRAINTS_PATH.read_text(encoding="utf-8"))
        with driver.session(database=self.settings.neo4j_database) as session:
            for statement in statements:
                session.run(statement).consume()

    def health(self) -> dict[str, Any]:
        if not self.enabled:
            return {"status": "disabled"}
        try:
            driver = self.connect()
            with driver.session(database=self.settings.neo4j_database) as session:
                session.run("RETURN 1").consume()
        except Exception as exc:
            return {"status": "error", "error": str(exc)}
        return {"status": "ok"}

    def sync_case(self, conn: Any, case_id: str) -> None:
        if not self.enabled:
            return
        row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            return
        graph = api_views.case_graph(conn, row)
        nodes = list(graph["nodes"])
        edges = list(graph["edges"])

        alert_rows = conn.execute(
            "SELECT * FROM alerts WHERE case_id = ? ORDER BY observed_at, id",
            (case_id,),
        ).fetchall()
        case_node = f"case:{case_id}"
        for alert in alert_rows:
            node_id = f"alert:{alert['id']}"
            nodes.append(
                {
                    "id": node_id,
                    "type": "alert",
                    "label": str(alert["title"])[:160],
                    "properties": {
                        "alert_id": alert["id"],
                        "source": alert["source"],
                        "source_type": alert["source_type"],
                        "severity": alert["severity"],
                        "observed_at": alert["observed_at"],
                    },
                }
            )
            edges.append(
                {
                    "id": f"edge:has_alert:{case_node}:{node_id}",
                    "type": "has_alert",
                    "source": case_node,
                    "target": node_id,
                    "properties": {},
                }
            )

        try:
            driver = self.connect()
            with driver.session(database=self.settings.neo4j_database) as session:
                session.execute_write(self._sync_tx, case_id, nodes, edges)
        except GraphUnavailable:
            raise
        except Exception as exc:  # pragma: no cover - depends on server
            raise GraphUnavailable(str(exc)) from exc

    @staticmethod
    def _sync_tx(
        tx: Any,
        case_id: str,
        nodes: Iterable[dict[str, Any]],
        edges: Iterable[dict[str, Any]],
    ) -> None:
        for node in nodes:
            node_type = str(node["type"])
            label = _safe_label(node_type)
            key, key_value = _node_key(node_type, str(node["id"]))
            props: dict[str, Any] = {
                key: key_value,
                "node_id": str(node["id"]),
                "type": node_type,
                "label": str(node["label"]),
            }
            props.update(node.get("properties") or {})
            if node_type == "entity":
                tx.run(
                    f"MERGE (n:`{label}` {{{key}: $key_value}}) "
                    "SET n += $props "
                    "SET n.case_ids = CASE "
                    "  WHEN $case_id IN coalesce(n.case_ids, []) THEN n.case_ids "
                    "  ELSE coalesce(n.case_ids, []) + $case_id END",
                    key_value=key_value,
                    props=props,
                    case_id=case_id,
                ).consume()
            else:
                props["case_ids"] = [case_id]
                tx.run(
                    f"MERGE (n:`{label}` {{{key}: $key_value}}) "
                    "SET n += $props",
                    key_value=key_value,
                    props=props,
                ).consume()

        for edge in edges:
            rel = _safe_relationship(str(edge["type"]))
            tx.run(
                f"MATCH (a {{node_id: $source}}), (b {{node_id: $target}}) "
                f"MERGE (a)-[r:`{rel}`]->(b) "
                "SET r.edge_type = $edge_type, r.case_id = $case_id",
                source=str(edge["source"]),
                target=str(edge["target"]),
                edge_type=str(edge["type"]),
                case_id=case_id,
            ).consume()

    def case_graph(self, case_id: str) -> dict[str, Any]:
        driver = self.connect()
        with driver.session(database=self.settings.neo4j_database) as session:
            node_rows = session.run(
                "MATCH (n) "
                "WHERE n.case_id = $case_id "
                "   OR $case_id IN coalesce(n.case_ids, []) "
                "RETURN n",
                case_id=case_id,
            ).data()
            edge_rows = session.run(
                "MATCH (a)-[r]->(b) "
                "WHERE (a.case_id = $case_id OR $case_id IN coalesce(a.case_ids, [])) "
                "  AND (b.case_id = $case_id OR $case_id IN coalesce(b.case_ids, [])) "
                "RETURN a.node_id AS source, b.node_id AS target, "
                "       type(r) AS rel_type, properties(r) AS props",
                case_id=case_id,
            ).data()

        nodes: dict[str, dict[str, Any]] = {}
        for row in node_rows:
            raw = row.get("n") or {}
            node_id = str(raw.get("node_id") or "")
            if not node_id:
                continue
            props = {k: v for k, v in dict(raw).items() if k not in INTERNAL_KEYS}
            nodes[node_id] = {
                "id": node_id,
                "type": str(raw.get("type") or "other"),
                "label": str(raw.get("label") or node_id)[:160],
                "properties": props,
            }

        edges: dict[str, dict[str, Any]] = {}
        for row in edge_rows:
            source = str(row.get("source") or "")
            target = str(row.get("target") or "")
            edge_type = str(row.get("props", {}).get("edge_type") or row.get("rel_type"))
            if source not in nodes or target not in nodes:
                continue
            edge_id = f"edge:{edge_type}:{source}:{target}"
            props = {
                k: v
                for k, v in dict(row.get("props") or {}).items()
                if k not in {"case_id", "edge_type"}
            }
            edges[edge_id] = {
                "id": edge_id,
                "type": edge_type,
                "source": source,
                "target": target,
                "properties": props,
            }
        return {
            "nodes": sorted(nodes.values(), key=lambda item: (item["type"], item["id"])),
            "edges": sorted(edges.values(), key=lambda item: item["id"]),
        }

    def rebuild_all(self, conn: Any) -> int:
        if not self.enabled:
            return 0
        rows = conn.execute("SELECT id FROM cases ORDER BY created_at, id").fetchall()
        count = 0
        for row in rows:
            self.sync_case(conn, str(row["id"]))
            count += 1
        return count


def _split_cypher(script: str) -> list[str]:
    statements: list[str] = []
    buffer: list[str] = []
    for line in script.splitlines():
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        buffer.append(line)
        if ";" in line:
            text = "\n".join(buffer)
            for part in text.split(";"):
                part = part.strip()
                if part:
                    statements.append(part)
            buffer = []
    tail = "\n".join(buffer).strip()
    if tail:
        statements.append(tail)
    return statements
