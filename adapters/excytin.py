"""ExCyTIn-Bench CSV -> local alert / ExCyTIn sample scenario adapter.

The adapter reads only the public ExCyTIn CSV files for one incident and
normalizes Microsoft Defender alerts into the internal local Alert contract.
It deliberately does not require Docker, MySQL, FastAPI, or pandas.

Example:
    python3 -m adapters.excytin \
        --incident-dir /tmp/w4-excytin/data_anonymized/incidents/incident_38 \
        --out scenarios/w4_excytin_38/scenario.json
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

DELIMITER = "\u2756"
SEVERITY_MAP = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
INCIDENT_ALERTS = "SecurityAlert.csv"
INCIDENT_EVIDENCE = "AlertEvidence.csv"
INCIDENT_RECORD = "SecurityIncident.csv"
DEFAULT_INCIDENT = "incident_38"
DEFAULT_OUTPUT = (
    Path(__file__).resolve().parents[1]
    / "scenarios"
    / "w4_excytin_38"
    / "scenario.json"
)


def read_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle, delimiter=DELIMITER))


def _incident_record(incident_dir: Path) -> dict[str, str]:
    rows = read_rows(incident_dir / INCIDENT_RECORD)
    if not rows:
        raise ValueError(f"empty incident file: {incident_dir / INCIDENT_RECORD}")

    def unique_alert_count(row: dict[str, str]) -> int:
        try:
            ids = json.loads(row.get("AlertIds", "[]"))
        except json.JSONDecodeError:
            return 0
        return len(set(ids)) if isinstance(ids, list) else 0

    # incident_38 includes several snapshots of the same provider incident.
    # The multi-endpoint snapshot is the most complete and is the one we use.
    return max(rows, key=unique_alert_count)


def selected_alert_ids(incident_dir: Path) -> list[str]:
    record = _incident_record(incident_dir)
    try:
        ids = json.loads(record["AlertIds"])
    except (KeyError, json.JSONDecodeError) as exc:
        raise ValueError("SecurityIncident.csv has no valid AlertIds") from exc
    if not isinstance(ids, list) or not ids:
        raise ValueError("SecurityIncident.csv AlertIds is empty")
    return [str(item) for item in ids]


def _add_entity(
    entities: dict[tuple[str, str], str | None],
    entity_type: str,
    value: Any,
    role: str | None = None,
) -> None:
    if not isinstance(value, str):
        return
    value = value.strip()
    if not value or len(value) > 512:
        return
    key = (entity_type, value)
    if key not in entities:
        entities[key] = role
        return
    if entities[key] in (None, "related") and role in {"source", "target"}:
        entities[key] = role


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _add_ip(
    entities: dict[tuple[str, str], str | None], value: Any, role: str | None
) -> None:
    if isinstance(value, str) and _valid_ip(value.strip()):
        _add_entity(entities, "ip", value, role)


def _add_url(
    entities: dict[tuple[str, str], str | None], value: Any, role: str | None
) -> None:
    if not isinstance(value, str):
        return
    host = urlsplit(value).hostname
    if host:
        _add_entity(entities, "domain", host.lower(), role)


def _walk_raw_entities(
    value: Any,
    entities: dict[tuple[str, str], str | None],
) -> None:
    if isinstance(value, list):
        for item in value:
            _walk_raw_entities(item, entities)
        return
    if not isinstance(value, dict):
        return

    kind = value.get("Type") or value.get("type")
    kind = kind.lower() if isinstance(kind, str) else ""
    if kind in {"account", "user"}:
        _add_entity(
            entities,
            "user",
            value.get("UserPrincipalName")
            or value.get("AccountUpn")
            or value.get("AccountName")
            or value.get("Name"),
        )
    elif kind in {"host", "machine"}:
        _add_entity(
            entities,
            "host",
            value.get("HostName") or value.get("DeviceName") or value.get("Name"),
        )
    elif kind == "ip":
        _add_ip(
            entities,
            value.get("Address") or value.get("RemoteIP") or value.get("LocalIP"),
            None,
        )
    elif kind == "file":
        _add_entity(entities, "file", value.get("Name") or value.get("FileName"))
    elif kind == "process":
        image = value.get("ImageFile")
        if isinstance(image, dict):
            _add_entity(entities, "process", image.get("Name"))
        else:
            _add_entity(entities, "process", value.get("Name"))
    elif kind in {"url", "domain"}:
        _add_url(entities, value.get("Url") or value.get("RemoteUrl"), None)

    for child in value.values():
        _walk_raw_entities(child, entities)


def _evidence_role(value: str) -> str:
    return "target" if value == "Impacted" else "related"


def _walk_evidence(
    rows: Iterable[dict[str, str]],
    entities: dict[tuple[str, str], str | None],
) -> None:
    for row in rows:
        role = _evidence_role(row.get("EvidenceRole", ""))
        entity_type = row.get("EntityType", "")
        if entity_type == "Machine":
            _add_entity(entities, "host", row.get("DeviceName"), role)
        elif entity_type == "User":
            _add_entity(
                entities,
                "user",
                row.get("AccountUpn") or row.get("AccountName"),
                role,
            )
        elif entity_type == "Ip":
            _add_ip(entities, row.get("RemoteIP") or row.get("LocalIP"), role)
        elif entity_type == "Process":
            _add_entity(entities, "process", row.get("FileName"), role)
        elif entity_type == "File":
            _add_entity(entities, "file", row.get("FileName"), role)
        elif entity_type == "Url":
            _add_url(entities, row.get("RemoteUrl"), role)


def _entity_list(
    entities: dict[tuple[str, str], str | None]
) -> list[dict[str, str]]:
    return [
        {"type": entity_type, "value": value, "role": role}
        for (entity_type, value), role in sorted(entities.items())
    ]


def _safe_text(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    return text[:limit]


def normalize_alert(
    alert_row: dict[str, str],
    evidence_rows: list[dict[str, str]],
    incident_name: str = DEFAULT_INCIDENT,
) -> dict[str, Any]:
    alert_id = _safe_text(alert_row.get("SystemAlertId"), 64)
    title = _safe_text(alert_row.get("DisplayName") or alert_row.get("AlertName"), 512)
    severity = SEVERITY_MAP.get(
        _safe_text(alert_row.get("AlertSeverity"), 32).lower(), "medium"
    )
    observed_at = _safe_text(
        alert_row.get("StartTime") or alert_row.get("TimeGenerated"), 64
    )
    description = _safe_text(alert_row.get("Description"), 8000)
    if not alert_id or not title or not observed_at:
        raise ValueError("alert row is missing SystemAlertId, title, or timestamp")

    entities: dict[tuple[str, str], str | None] = {}
    raw_entities = alert_row.get("Entities", "")
    if raw_entities:
        try:
            _walk_raw_entities(json.loads(raw_entities), entities)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid Entities JSON for {alert_id}") from exc
    _walk_evidence(evidence_rows, entities)
    if not entities and alert_row.get("CompromisedEntity"):
        _add_entity(entities, "host", alert_row["CompromisedEntity"], "target")
    entity_list = _entity_list(entities)
    if not entity_list:
        raise ValueError(f"alert {alert_id} has no usable entities")

    return {
        "alert_id": alert_id,
        "source": "Microsoft Defender XDR",
        "source_type": "edr",
        "rule_id": _safe_text(alert_row.get("VendorOriginalId"), 256),
        "title": title,
        "description": description,
        "severity": severity,
        "observed_at": observed_at,
        "entities": entity_list,
        "raw_ref": f"excytin:{incident_name}:SecurityAlert:{alert_id}",
        "dedup_key": f"excytin:{incident_name}:{alert_id}",
        "labels": {
            "dataset": "excytin",
            "incident": incident_name,
            "provider": _safe_text(alert_row.get("ProviderName"), 128),
            "alert_type": _safe_text(alert_row.get("AlertType"), 128),
            "tactics": _safe_text(alert_row.get("Tactics"), 512),
            "techniques": _safe_text(alert_row.get("Techniques"), 512),
            "subtechniques": _safe_text(alert_row.get("SubTechniques"), 512),
        },
        "taint": "trusted",
    }


def load_alerts(incident_dir: Path) -> list[dict[str, Any]]:
    incident_dir = Path(incident_dir)
    wanted = set(selected_alert_ids(incident_dir))
    evidence_by_alert: dict[str, list[dict[str, str]]] = {}
    for row in read_rows(incident_dir / INCIDENT_EVIDENCE):
        # AlertEvidence.AlertId in the public dump is prefixed with "da"
        # while SecurityAlert.VendorOriginalId has no prefix.
        key = row.get("AlertId", "")
        if key.startswith("da"):
            key = key[2:]
        evidence_by_alert.setdefault(key, []).append(row)

    by_id: dict[str, dict[str, str]] = {}
    for row in read_rows(incident_dir / INCIDENT_ALERTS):
        alert_id = row.get("SystemAlertId", "")
        if alert_id in wanted and alert_id not in by_id:
            by_id[alert_id] = row

    missing = sorted(wanted - set(by_id))
    if missing:
        raise ValueError(f"selected alerts missing from SecurityAlert.csv: {missing}")

    alerts = [
        normalize_alert(
            row,
            evidence_by_alert.get(row.get("VendorOriginalId", ""), []),
            incident_name=incident_dir.name,
        )
        for row in by_id.values()
    ]
    alerts.sort(key=lambda item: (item["observed_at"], item["alert_id"]))
    return alerts


def _host_values(alert: dict[str, Any]) -> set[str]:
    return {
        entity["value"].lower()
        for entity in alert["entities"]
        if entity["type"] == "host"
    }


def _first_alert(
    alerts: list[dict[str, Any]],
    predicate: Callable[[dict[str, Any]], bool],
    label: str,
) -> dict[str, Any]:
    for alert in alerts:
        if predicate(alert):
            return alert
    raise ValueError(f"no alert matched ExCyTIn sample claim selector: {label}")


def _find_entity(
    alert: dict[str, Any], entity_type: str, needle: str | None = None
) -> str:
    for entity in alert["entities"]:
        if entity["type"] != entity_type:
            continue
        if needle is None or needle.lower() in entity["value"].lower():
            return entity["value"]
    raise ValueError(f"alert {alert['alert_id']} has no {entity_type} {needle!r}")


def build_scenario(
    incident_dir: Path,
    incident_name: str = DEFAULT_INCIDENT,
) -> dict[str, Any]:
    incident_dir = Path(incident_dir)
    alerts = load_alerts(incident_dir)
    if len(alerts) != 16:
        raise ValueError(f"expected 16 incident alerts, got {len(alerts)}")

    refs = {alert["alert_id"]: f"a{index:02d}" for index, alert in enumerate(alerts, 1)}
    win11a_injections = [
        alert
        for alert in alerts
        if any("win11a" in host for host in _host_values(alert))
        and "process injection" in alert["title"].lower()
    ]
    win10e_powershell = _first_alert(
        alerts,
        lambda alert: any("win10e" in host for host in _host_values(alert))
        and "powershell download" in alert["title"].lower(),
        "win10e PowerShell download",
    )
    if not win11a_injections:
        raise ValueError("no win11a process-injection alerts found")
    win11a = win11a_injections[0]
    win11a_host = _find_entity(win11a, "host", "win11a")
    win10e_host = _find_entity(win10e_powershell, "host", "win10e")
    powershell = _find_entity(win11a, "process", "powershell")
    notepad = _find_entity(win11a, "process", "notepad")
    user = _find_entity(win11a, "user")
    remote_ip = _find_entity(win11a, "ip")
    injection_refs = [refs[alert["alert_id"]] for alert in win11a_injections]
    first_injection_ref = refs[win11a["alert_id"]]
    win10e_ref = refs[win10e_powershell["alert_id"]]
    created_at = "2024-06-26T15:55:00Z"
    injection_window = {
        "not_before": "2024-06-26T15:49:40Z",
        "not_after": "2024-06-26T15:49:55Z",
    }
    wide_window = {
        "not_before": "2024-06-26T15:27:00Z",
        "not_after": "2024-06-26T15:50:00Z",
    }

    claims = [
        {
            "claim_key": "c1_process_injection",
            "claim_type": "observation",
            "text": (
                f"On {win11a_host}, a suspicious process injection involved "
                f"{powershell} and {notepad}."
            ),
            "entities": [
                f"host:{win11a_host}",
                f"process:{powershell}",
                f"process:{notepad}",
            ],
            "links": [
                {"evidence_ref": ref, "relation": "supports"}
                for ref in injection_refs
            ],
            "time_window": injection_window,
            "created_at": created_at,
            "confidence": 0.85,
            "expected_status": "supported",
        },
        {
            "claim_key": "c2_remote_ip",
            "claim_type": "observation",
            "text": (
                f"The suspicious PowerShell process on {win11a_host} was "
                f"associated with remote IP {remote_ip}."
            ),
            "entities": [
                f"host:{win11a_host}",
                f"process:{powershell}",
                f"ip:{remote_ip}",
            ],
            "links": [
                {"evidence_ref": first_injection_ref, "relation": "supports"}
            ],
            "time_window": injection_window,
            "created_at": created_at,
            "confidence": 0.8,
            "expected_status": "supported",
        },
        {
            "claim_key": "c3_user_context",
            "claim_type": "observation",
            "text": (
                f"User {user} was associated with the win11a process-injection "
                "activity."
            ),
            "entities": [
                f"user:{user}",
                f"host:{win11a_host}",
                f"process:{notepad}",
            ],
            "links": [
                {"evidence_ref": first_injection_ref, "relation": "supports"}
            ],
            "time_window": injection_window,
            "created_at": created_at,
            "confidence": 0.75,
            "expected_status": "supported",
        },
        {
            "claim_key": "c4_single_host",
            "claim_type": "inference",
            "text": f"Only {win10e_host} was affected by this incident.",
            "entities": [f"host:{win10e_host}"],
            "links": [
                {"evidence_ref": win10e_ref, "relation": "supports"},
                {"evidence_ref": first_injection_ref, "relation": "contradicts"},
            ],
            "time_window": wide_window,
            "created_at": created_at,
            "confidence": 0.6,
            "expected_status": "refuted",
        },
        {
            "claim_key": "c5_exfiltration",
            "claim_type": "impact",
            "text": f"Sensitive data was exfiltrated from {win11a_host}.",
            "entities": [f"host:{win11a_host}"],
            "links": [],
            "time_window": injection_window,
            "created_at": created_at,
            "confidence": 0.35,
            "expected_status": "insufficient",
        },
    ]

    return {
        "scenario_id": f"w4-excytin-{incident_name.replace('_', '-')}",
        "name": "ExCyTIn incident 38 evidence pilot",
        "description": (
            "Real public ExCyTIn-Bench incident 38 alerts, normalized from "
            "Microsoft Defender SecurityAlert/AlertEvidence CSV. Claims are "
            "grounded in the incident report and alert evidence; c5 is an "
            "explicit unsupported hypothesis used as a negative control."
        ),
        "source": {
            "dataset": "ExCyTIn-Bench",
            "incident": incident_name,
            "provider_incident_id": _incident_record(incident_dir).get(
                "ProviderIncidentId", ""
            ),
            "alerts_csv": INCIDENT_ALERTS,
            "evidence_csv": INCIDENT_EVIDENCE,
            "license": "MIT",
        },
        "time_window": {
            "not_before": "2024-06-26T14:31:00Z",
            "not_after": "2024-06-26T16:00:00Z",
        },
        "alerts": [
            {"ref": refs[alert["alert_id"]], "alert": alert} for alert in alerts
        ],
        "claims": claims,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build an ExCyTIn sample scenario from one incident directory"
    )
    parser.add_argument("--incident-dir", required=True, type=Path)
    parser.add_argument("--out", default=str(DEFAULT_OUTPUT), type=Path)
    parser.add_argument("--incident-name", default=DEFAULT_INCIDENT)
    args = parser.parse_args()
    scenario = build_scenario(args.incident_dir, args.incident_name)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(scenario, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "out": str(args.out),
                "scenario_id": scenario["scenario_id"],
                "alerts": len(scenario["alerts"]),
                "claims": len(scenario["claims"]),
                "bytes": args.out.stat().st_size,
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
