"""Investigator v1: on-demand, pull-by-need evidence collection.

The investigator answers one question for an existing case: *what does the
external log platform already know about the entities in this case?*  It never
bulk-ingests the platform.  Instead it derives the entity set from the case
alerts and claims, queries the frozen ``/v1/query`` HTTP contract page by page,
normalises matching hits into pseudo-alerts, persists them as evidence, links
them to claims, and re-runs CEV.  The same entry point ``run_investigation`` is
used by the manual HTTP endpoint and by the opt-in ingest auto-trigger.

Design notes
------------

* **Claim-less platform-feed cases.**  Cases created by ``POST /v1/alerts``
  have no scenario claims.  For those cases only, the investigator derives one
  ``observation`` and one ``action_rationale`` claim per linked alert with
  deterministic keys ``auto-obs:{alert_id}`` / ``auto-rationale:{alert_id}``.
  Scenario cases already carry human-authored claims and are never modified by
  auto-derivation.
* **AUTO_CLAIM_HALF_WINDOW = 4 hours.**  Alert feeds often attach the first
  alert a few hours after the underlying activity.  A symmetric +/-4h window
  lets alert evidence and on-demand platform hits meet the CEV temporal check
  while staying narrow enough that unrelated daily activity cannot support the
  auto claim.  It is a fixed constant, not an environment knob.
* **Contradicts semantics are reserved.**  v1 only writes ``supports`` links.
  A platform hit is never promoted to counter-evidence automatically; that
  needs a future, explicit correlation rule so a benign log line cannot refute
  a claim by accident.
* **Transaction boundary.**  All platform HTTP requests happen before
  ``BEGIN IMMEDIATE``.  The write lock is held only for the database work
  (evidence, links, snapshot, CEV, audit).  On failure the transaction is
  rolled back and a fresh short transaction records ``investigate.started`` and
  ``investigate.finished`` with ``ok=false``.

Environment variables are read at call time (never at import time), matching
``app_bare/firewall.py``:

======================  =========================================  =================
Variable                Meaning                                    Default
======================  =========================================  =================
SOC_LOGHUB_URL          Log platform base URL                      unset (disabled)
SOC_LOGHUB_TOKEN        Bearer token                               loghub-sim-alpha1
SOC_INVESTIGATION_SOURCES comma-separated source_type allowlist    edr,ndr,identity
SOC_INVESTIGATION_WINDOW_MINUTES  padding around alert times          30
SOC_INVESTIGATION_MAX_PER_SOURCE  per-source hit budget               200
SOC_INVESTIGATION_AUTO  "1" enables ingest auto-trigger            off
SOC_INVESTIGATION_TAINT_MAP  per-source taint, e.g. "ndr=untrusted"   unset (all trusted)
======================  =========================================  =================
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from . import cev
from .evidence import (
    SOURCE_GROUP_BY_TYPE,
    add_claim,
    add_evidence_from_alert,
    entity_key,
    parse_iso,
    update_case_snapshot,
)
from .server import append_audit, canonical_json, now_iso

DEFAULT_TOKEN = "loghub-sim-alpha1"
DEFAULT_SOURCES = "edr,ndr,identity"
DEFAULT_WINDOW_MINUTES = 30
DEFAULT_MAX_PER_SOURCE = 200
PLATFORM_TIMEOUT_SECONDS = 5
MAX_PAGE_LIMIT = 200

AUTO_CLAIM_HALF_WINDOW = timedelta(hours=4)

TITLE_BY_SOURCE = {
    "edr": "EDR log hit",
    "ndr": "NDR log hit",
    "identity": "Identity log hit",
    "waf": "WAF log hit",
    "asset": "Asset log hit",
    "threat_intel": "Threat-intel log hit",
    "sandbox": "Sandbox log hit",
    "ticket": "Ticket log hit",
    "knowledge": "Knowledge log hit",
    "other": "Log platform hit",
}

_TAINT_VALUES = frozenset({"trusted", "untrusted", "mixed"})


def _parse_taint_map(sources: list[str]) -> dict[str, str]:
    """Parse SOC_INVESTIGATION_TAINT_MAP ("ndr=untrusted,identity=mixed").

    Unlisted configured sources stay "trusted"; bad config raises ValueError
    so a mistyped override fails loudly instead of silently re-tainting
    evidence.
    """
    raw = os.environ.get("SOC_INVESTIGATION_TAINT_MAP", "")
    if not raw.strip():
        return {}
    mapping: dict[str, str] = {}
    for item in raw.split(","):
        entry = item.strip()
        if not entry:
            continue
        source_type, sep, taint = entry.partition("=")
        source_type = source_type.strip()
        taint = taint.strip()
        if sep != "=" or not source_type or taint not in _TAINT_VALUES:
            raise ValueError(
                f"invalid SOC_INVESTIGATION_TAINT_MAP entry: {item!r}"
            )
        mapping[source_type] = taint
    unknown = sorted(set(mapping) - set(sources))
    if unknown:
        raise ValueError(
            f"SOC_INVESTIGATION_TAINT_MAP names unconfigured sources: {unknown}"
        )
    return mapping


class InvestigatorError(Exception):
    """Base class for structured investigator failures."""


class InvestigatorNotConfigured(InvestigatorError):
    """``SOC_LOGHUB_URL`` is unset."""


class InvestigationCaseNotFound(InvestigatorError):
    """The requested case does not exist."""


class InvestigationNoAlerts(InvestigatorError):
    """The case has no alerts, so there is nothing to investigate."""


class PlatformError(InvestigatorError):
    """A platform request failed; the whole investigation is aborted."""

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail
        self.audited = False


# ---------------------------------------------------------------------------
# dynamic configuration
# ---------------------------------------------------------------------------


def _env(name: str, default: str) -> str:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip()


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(minimum, int(raw.strip()))
    except ValueError:
        return default


def _base_url() -> str:
    return (os.environ.get("SOC_LOGHUB_URL") or "").strip().rstrip("/")


def _token() -> str:
    return _env("SOC_LOGHUB_TOKEN", DEFAULT_TOKEN)


def _sources() -> list[str]:
    raw = _env("SOC_INVESTIGATION_SOURCES", DEFAULT_SOURCES)
    sources: list[str] = []
    for item in raw.split(","):
        source_type = item.strip()
        if not source_type:
            continue
        if source_type not in SOURCE_GROUP_BY_TYPE:
            print(
                f"investigator: skipping unknown source_type {source_type!r}",
                file=sys.stderr,
            )
            continue
        if source_type not in sources:
            sources.append(source_type)
    return sources


def _window_minutes() -> int:
    return _env_int("SOC_INVESTIGATION_WINDOW_MINUTES", DEFAULT_WINDOW_MINUTES)


def _max_per_source() -> int:
    return _env_int(
        "SOC_INVESTIGATION_MAX_PER_SOURCE", DEFAULT_MAX_PER_SOURCE, minimum=1
    )


# ---------------------------------------------------------------------------
# time / entity helpers
# ---------------------------------------------------------------------------


def _format_ts(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _claim_entity_keys(conn: sqlite3.Connection, case_id: str) -> dict[str, set[str]]:
    rows = conn.execute(
        "SELECT c.claim_id, ce.entity_key FROM claims c "
        "LEFT JOIN claim_entities ce ON ce.claim_id = c.claim_id "
        "WHERE c.case_id = ? ORDER BY c.created_at, c.claim_id",
        (case_id,),
    ).fetchall()
    result: dict[str, set[str]] = {}
    for row in rows:
        result.setdefault(str(row["claim_id"]), set())
        if row["entity_key"] is not None:
            result[str(row["claim_id"])].add(str(row["entity_key"]))
    return result


def _explore_entities(
    alerts: list[dict[str, Any]],
    claim_entity_keys: dict[str, set[str]],
) -> dict[str, dict[str, str]]:
    """Union alert entities with claim entity keys, deduplicated by entity_key."""

    entities: dict[str, dict[str, str]] = {}
    for alert in alerts:
        for entity in alert.get("entities") or []:
            entity_type = str(entity.get("type", "")).strip()
            value = str(entity.get("value", "")).strip()
            if not entity_type or not value:
                continue
            key = entity_key(entity_type, value)
            entities.setdefault(key, {"type": entity_type, "value": value})
    for keys in claim_entity_keys.values():
        for key in keys:
            entity_type, _, value = key.partition(":")
            if entity_type and value:
                entities.setdefault(
                    key, {"type": entity_type, "value": value}
                )
    return entities


def _leaf_strings(node: Any) -> list[str]:
    values: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
        elif isinstance(value, str):
            values.append(value)

    walk(node)
    return values


_CASEFOLD_TYPES = frozenset({"user", "host", "domain", "process"})


def _value_variants(entity_type: str, value: str) -> list[str]:
    """Comparison variants for one entity value.

    Entities of type ``user``/``host``/``domain``/``process`` compare
    case-insensitively; domain values lose a trailing dot; FQDN host/domain
    values also try their first label so an alert entity ``WS07.corp.local``
    can match a platform leaf ``ws07``. Entity keys in the DB stay
    case-normalized via ``evidence.entity_key``.
    """
    canonical = value.strip()
    lowered = canonical.casefold()
    variants = [canonical]
    if entity_type in _CASEFOLD_TYPES and lowered not in variants:
        variants.append(lowered)
    if entity_type in {"domain", "host"}:
        trimmed = lowered.rstrip(".")
        if trimmed not in variants:
            variants.append(trimmed)
        if "." in trimmed:
            label = canonical.split(".", 1)[0].casefold()
            if label and label not in variants:
                variants.append(label)
    result: list[str] = []
    for variant in variants:
        if variant and variant not in result:
            result.append(variant)
    return result


def _platform_query_entities(
    entity_list: list[dict[str, str]],
) -> list[dict[str, str]]:
    """Query-side entity variants matching ``_value_variants`` semantics.

    Case-sensitive platforms only see the exact entity string, so case-folded
    spelling variants and bare-hostname labels are queried explicitly. The
    result list is deduplicated by ``evidence.entity_key`` and stable.
    """
    extended: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entity in entity_list:
        for variant in _value_variants(entity["type"], entity["value"]):
            key = (entity["type"], variant)
            if key not in seen:
                seen.add(key)
                extended.append({"type": entity["type"], "value": variant})
    return extended


def _hit_entities(
    event: Any, entities: list[dict[str, str]]
) -> list[dict[str, str]]:
    """Return queried entities that the platform event actually matched.

    Matching is normalized (see ``_value_variants``) so case differences and
    FQDN vs bare-hostname disagreements do not silently drop evidence.
    """

    leaves = [leaf.casefold() for leaf in _leaf_strings(event)]
    found: dict[str, dict[str, str]] = {}
    for entity in entities:
        for variant in _value_variants(entity["type"], entity["value"]):
            if any(leaf == variant or variant in leaf for leaf in leaves):
                found[entity_key(entity["type"], entity["value"])] = {
                    "type": entity["type"],
                    "value": entity["value"],
                    "role": "related",
                }
                break
    return [found[key] for key in sorted(found)]


# ---------------------------------------------------------------------------
# platform client
# ---------------------------------------------------------------------------


def _query_page(base_url: str, token: str, body: dict[str, Any]) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{base_url}/v1/query",
        data=canonical_json(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(
            request, timeout=PLATFORM_TIMEOUT_SECONDS
        ) as response:
            status = response.status
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise PlatformError(f"HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise PlatformError(f"transport error: {exc}") from exc
    if status != 200:
        raise PlatformError(f"HTTP {status}")
    try:
        payload = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise PlatformError("invalid JSON response") from exc
    if not isinstance(payload, dict):
        raise PlatformError("invalid response body")
    return payload


def _collect_hits(
    base_url: str,
    token: str,
    sources: list[str],
    window: dict[str, str],
    entities: list[dict[str, str]],
    max_per_source: int,
) -> tuple[list[dict[str, Any]], int, dict[str, dict[str, Any]]]:
    """Collect platform hits with per-source degradation.

    Returns ``(hits, raw_hit_total, source_status)``.  A failing source keeps
    whatever pages it produced and is reported in ``source_status``; only a
    total failure (every configured source down) raises ``PlatformError``.
    """

    hits: list[dict[str, Any]] = []
    total = 0
    source_status: dict[str, dict[str, Any]] = {}
    for source_type in sources:
        collected = 0
        cursor: str | None = None
        degraded: str | None = None
        while collected < max_per_source:
            remaining = max_per_source - collected
            body = {
                "source_type": source_type,
                "window": {"from": window["from"], "to": window["to"]},
                "entities": entities,
                "limit": min(MAX_PAGE_LIMIT, remaining),
                "cursor": cursor,
            }
            try:
                payload = _query_page(base_url, token, body)
            except PlatformError as exc:
                degraded = str(exc)
                break
            page_hits = payload.get("hits", [])
            if not isinstance(page_hits, list):
                degraded = "invalid hits response"
                break
            for hit in page_hits:
                if collected >= max_per_source:
                    break
                collected += 1
                total += 1
                if not isinstance(hit, dict):
                    print("investigator: skipping non-object platform hit", file=sys.stderr)
                    continue
                hit_source = hit.get("source_type")
                if not isinstance(hit_source, str) or hit_source not in SOURCE_GROUP_BY_TYPE:
                    print(
                        f"investigator: skipping hit with unknown source_type "
                        f"{hit_source!r}",
                        file=sys.stderr,
                    )
                    continue
                hits.append(hit)
            next_cursor = payload.get("next_cursor")
            if collected >= max_per_source or not next_cursor:
                break
            if not page_hits:
                # Defensive: a non-null cursor with no progress would loop.
                break
            cursor = str(next_cursor)
        source_status[source_type] = (
            {"ok": True, "hits": collected}
            if degraded is None
            else {"ok": False, "detail": degraded, "hits": collected}
        )
    failures = [
        f"{name}: {entry['detail']}"
        for name, entry in source_status.items()
        if not entry["ok"]
    ]
    if source_status and len(failures) == len(source_status):
        raise PlatformError("all sources unavailable: " + "; ".join(failures))
    return hits, total, source_status


# ---------------------------------------------------------------------------
# audit helpers
# ---------------------------------------------------------------------------


def _failure_started_payload(
    actor: str,
    sources: list[str] | None = None,
    window: dict[str, str] | None = None,
    entity_count: int = 0,
) -> dict[str, Any]:
    return {
        "sources": sources or [],
        "window": window,
        "entity_count": entity_count,
        "actor": actor,
    }


def record_failure(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str,
    actor: str,
    reason: str,
    started_payload: dict[str, Any] | None = None,
) -> None:
    """Record a bracketed failed investigation in its own short transaction."""

    try:
        conn.execute("ROLLBACK")
    except sqlite3.Error:
        pass
    conn.execute("BEGIN IMMEDIATE")
    try:
        append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "investigate.started",
            started_payload or _failure_started_payload(actor),
        )
        append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "investigate.finished",
            {"ok": False, "failure_reason": reason},
        )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------


def run_investigation(
    conn: sqlite3.Connection,
    case_id: str,
    trace_id: str,
    actor: str,
) -> dict[str, Any]:
    """Investigate one case on demand and return the summary contract."""

    case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        raise InvestigationCaseNotFound("case not found")
    alert_rows = conn.execute(
        "SELECT * FROM alerts WHERE case_id = ? ORDER BY observed_at, id",
        (case_id,),
    ).fetchall()
    if not alert_rows:
        raise InvestigationNoAlerts("case has no alerts to investigate")

    base_url = _base_url()
    if not base_url:
        raise InvestigatorNotConfigured("SOC_LOGHUB_URL is unset")

    alerts = [json.loads(row["payload"]) for row in alert_rows]
    observed = [parse_iso(row["observed_at"]) for row in alert_rows]
    padding = timedelta(minutes=_window_minutes())
    window = {
        "from": _format_ts(min(observed) - padding),
        "to": _format_ts(max(observed) + padding),
    }

    claim_entity_keys = _claim_entity_keys(conn, case_id)
    entities_by_key = _explore_entities(alerts, claim_entity_keys)
    entity_list = [
        {"type": entities_by_key[key]["type"], "value": entities_by_key[key]["value"]}
        for key in sorted(entities_by_key)
    ]
    platform_entities = _platform_query_entities(entity_list)

    sources = _sources()
    taint_by_source = _parse_taint_map(sources)
    max_per_source = _max_per_source()
    started_payload = {
        "sources": sources,
        "window": window,
        "entity_count": len(platform_entities),
        "actor": actor,
    }

    try:
        hits, platform_hits_total, source_status = _collect_hits(
            base_url,
            _token(),
            sources,
            window,
            platform_entities,
            max_per_source,
        )
    except Exception as exc:
        try:
            record_failure(
                conn,
                case_id,
                trace_id,
                actor,
                str(exc),
                started_payload=started_payload,
            )
            exc.audited = True  # type: ignore[attr-defined]
        except Exception as audit_exc:  # pragma: no cover - best effort
            print(f"investigator: failure audit failed: {audit_exc}", file=sys.stderr)
        raise

    try:
        conn.execute("BEGIN IMMEDIATE")
        current = conn.execute(
            "SELECT id FROM cases WHERE id = ?", (case_id,)
        ).fetchone()
        if current is None:
            raise InvestigationCaseNotFound("case not found")

        append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "investigate.started",
            started_payload,
        )

        claim_count = conn.execute(
            "SELECT COUNT(*) AS n FROM claims WHERE case_id = ?", (case_id,)
        ).fetchone()["n"]
        if int(claim_count) == 0:
            for alert_row, alert in zip(alert_rows, alerts):
                alert_evidence_id = add_evidence_from_alert(
                    conn, case_id, alert, trace_id
                )
                claim_entities = [
                    f"{entity['type']}:{entity['value']}"
                    for entity in (alert.get("entities") or [])
                    if entity.get("type") and entity.get("value")
                ]
                observed_at = parse_iso(alert_row["observed_at"])
                time_window = {
                    "not_before": _format_ts(observed_at - AUTO_CLAIM_HALF_WINDOW),
                    "not_after": _format_ts(observed_at + AUTO_CLAIM_HALF_WINDOW),
                }
                for claim_key, claim_type, text in (
                    (
                        f"auto-obs:{alert_row['id']}",
                        "observation",
                        f"Alert '{alert['title']}' was observed at "
                        f"{alert['observed_at']}.",
                    ),
                    (
                        f"auto-rationale:{alert_row['id']}",
                        "action_rationale",
                        f"Investigating alert '{alert['title']}' is warranted by "
                        f"the observed activity at {alert['observed_at']}.",
                    ),
                ):
                    claim_id = str(
                        uuid.uuid5(
                            uuid.NAMESPACE_URL,
                            f"soc-agent:{case_id}:claim:{claim_key}",
                        )
                    )
                    if (
                        conn.execute(
                            "SELECT 1 FROM claims WHERE claim_id = ?", (claim_id,)
                        ).fetchone()
                        is not None
                    ):
                        continue
                    add_claim(
                        conn,
                        case_id,
                        {
                            "claim_key": claim_key,
                            "claim_type": claim_type,
                            "text": text,
                            "entities": claim_entities,
                            "time_window": time_window,
                            "links": [
                                {
                                    "evidence_ref": alert_evidence_id,
                                    "relation": "supports",
                                }
                            ],
                            "created_by": "agent:investigator",
                        },
                        {alert_evidence_id: alert_evidence_id},
                        trace_id,
                    )

        claims = conn.execute(
            "SELECT claim_id FROM claims WHERE case_id = ? "
            "ORDER BY created_at, claim_id",
            (case_id,),
        ).fetchall()
        claim_keys = {
            str(row["claim_id"]): set(
                str(entity["entity_key"])
                for entity in conn.execute(
                    "SELECT entity_key FROM claim_entities WHERE claim_id = ?",
                    (row["claim_id"],),
                ).fetchall()
            )
            for row in claims
        }

        evidence_added = 0
        new_evidence_ids: list[str] = []
        for hit in hits:
            source_type = str(hit["source_type"])
            raw_ref = str(hit.get("raw_ref", ""))
            pseudo_id = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"soc-agent:{case_id}:hit:{raw_ref}",
                )
            )
            expected_id = str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"soc-agent:{case_id}:alert:{pseudo_id}",
                )
            )
            if (
                conn.execute(
                    "SELECT 1 FROM evidence WHERE evidence_id = ?", (expected_id,)
                ).fetchone()
                is not None
            ):
                continue
            event = hit.get("event")
            pseudo_alert = {
                "alert_id": pseudo_id,
                "source": f"loghub:{source_type}",
                "source_type": source_type,
                "title": TITLE_BY_SOURCE.get(
                    source_type, f"{source_type} log hit"
                ),
                "description": canonical_json(event)[:500],
                "entities": _hit_entities(event, entity_list),
                "observed_at": hit.get("observed_at"),
                "raw_ref": raw_ref,
                "taint": taint_by_source.get(source_type, "trusted"),
            }
            evidence_id = add_evidence_from_alert(
                conn, case_id, pseudo_alert, trace_id
            )
            new_evidence_ids.append(evidence_id)
            evidence_added += 1

        evidence_keys = {
            evidence_id: set(
                str(row["entity_key"])
                for row in conn.execute(
                    "SELECT entity_key FROM evidence_entities WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchall()
            )
            for evidence_id in new_evidence_ids
        }
        links_added = 0
        for claim_id, keys in claim_keys.items():
            if not keys:
                continue
            for evidence_id in new_evidence_ids:
                if not keys.intersection(evidence_keys[evidence_id]):
                    continue
                cursor = conn.execute(
                    "INSERT OR IGNORE INTO claim_evidence "
                    "(claim_id, evidence_id, relation, created_at) "
                    "VALUES (?, ?, 'supports', ?)",
                    (claim_id, evidence_id, now_iso()),
                )
                if cursor.rowcount == 1:
                    links_added += 1

        update_case_snapshot(conn, case_id, trace_id)
        results = cev.verify_case_claims(conn, case_id, trace_id)
        claim_rows = conn.execute(
            "SELECT claim_id, claim_type FROM claims WHERE case_id = ? "
            "ORDER BY created_at, claim_id",
            (case_id,),
        ).fetchall()
        claim_types = {
            str(row["claim_id"]): str(row["claim_type"]) for row in claim_rows
        }
        claims_summary = [
            {
                "claim_id": result["claim_id"],
                "claim_type": claim_types.get(result["claim_id"]),
                "status": result["status"],
                "source_groups": result.get("source_groups", []),
            }
            for result in results
        ]
        append_audit(
            conn,
            case_id,
            trace_id,
            actor,
            "investigate.finished",
            {
                "ok": True,
                "evidence_added": evidence_added,
                "links_added": links_added,
                "source_status": source_status,
                "claims_status": {
                    item["claim_id"]: item["status"] for item in claims_summary
                },
            },
        )
        conn.execute("COMMIT")
    except Exception as exc:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        try:
            record_failure(
                conn,
                case_id,
                trace_id,
                actor,
                str(exc),
                started_payload=started_payload,
            )
            exc.audited = True  # type: ignore[attr-defined]
        except Exception as audit_exc:  # pragma: no cover - best effort
            print(f"investigator: failure audit failed: {audit_exc}", file=sys.stderr)
        raise

    return {
        "sources_queried": sources,
        "evidence_added": evidence_added,
        "links_added": links_added,
        "platform_hits_total": platform_hits_total,
        "source_status": source_status,
        "claims": claims_summary,
    }

