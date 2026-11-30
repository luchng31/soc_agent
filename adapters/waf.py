"""WAF JSONL -> local alert adapter.

Reads one WAF event per line and emits one normalized local Alert per line.
The adapter is dependency-free (Python standard library only) and keeps the
output deterministic: the same input bytes always produce the same alerts.

Example:
    python3 -m adapters.waf \
        --in adapters/fixtures/waf_sample.jsonl \
        --out /tmp/waf-alerts.jsonl

    python3 -m adapters.waf \
        --in adapters/fixtures/waf_sample.jsonl \
        --push http://127.0.0.1:8080 \
        --token "$SOC_BARE_ANALYST_TOKEN"

WAF becoming its own ``source_type`` (and therefore its own
``source_group``) is what allows CEV's source-independence rule to count WAF
evidence separately from EDR/NDR evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote

from app_bare.server import (
    ENTITY_ROLES,
    ENTITY_TYPES,
    SEVERITIES,
    SOURCE_TYPES,
    TAINTS,
)

DEFAULT_SOURCE = "waf"
DEFAULT_TAINT = "trusted"
DEFAULT_ACTION = "allow"
WAF_ACTIONS = ("block", "deny", "monitor", "allow")

# Rule messages containing one of these markers are treated as attack-family
# detections for monitor/allow events (which otherwise stay low severity).
ATTACK_FAMILY_KEYWORDS = (
    "attack",
    "command injection",
    "cross-site",
    "exploit",
    "lfi",
    "path traversal",
    "rce",
    "rfi",
    "script",
    "shell",
    "sql injection",
    "sqli",
    "ssrf",
    "traversal",
    "union select",
    "webshell",
    "xss",
    "xxe",
)

TIMESTAMP_ALIASES = ("timestamp", "ts", "observed_at")
SRC_IP_ALIASES = ("client_ip", "src_ip", "remote_addr")
PATH_ALIASES = ("uri", "url", "path")
STATUS_ALIASES = ("status", "status_code")
RULE_ALIASES = ("rule", "rule_id")
RULE_MSG_ALIASES = ("msg", "rule_msg")
HOST_ALIASES = ("host", "hostname")

_EPOCH_RE = re.compile(r"-?\d+(?:\.\d+)?")


class AdapterError(ValueError):
    """A line-level WAF normalization failure."""


# ---------------------------------------------------------------------------
# field helpers
# ---------------------------------------------------------------------------

def pick(
    event: dict[str, Any],
    aliases: Iterable[str],
    *,
    allow_empty: bool = False,
    default: Any = None,
) -> Any:
    """Return the first present alias value, treating blanks as absent."""

    for alias in aliases:
        if alias not in event:
            continue
        value = event[alias]
        if value is None:
            continue
        if isinstance(value, str):
            if not allow_empty and not value.strip():
                continue
            return value
        return value
    return default


def _format_utc(value: datetime) -> str:
    return (
        value.astimezone(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def normalize_timestamp(value: Any) -> str:
    """Normalize ISO-8601 or epoch seconds to a UTC ``...Z`` timestamp."""

    if isinstance(value, bool):
        raise AdapterError("timestamp must be ISO-8601 or epoch seconds")
    if isinstance(value, (int, float)):
        return _format_utc(_epoch_to_datetime(float(value)))
    if not isinstance(value, str):
        raise AdapterError("timestamp must be ISO-8601 or epoch seconds")

    text = value.strip()
    if not text:
        raise AdapterError("timestamp is empty")
    if _EPOCH_RE.fullmatch(text):
        return _format_utc(_epoch_to_datetime(float(text)))

    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AdapterError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        # A WAF may log naive local time; assume UTC rather than dropping the
        # event, and always emit an explicit UTC timestamp downstream.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return _format_utc(parsed)


def _epoch_to_datetime(seconds: float) -> datetime:
    if abs(seconds) >= 1_000_000_000_000:  # tolerate millisecond epochs
        seconds /= 1000.0
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    except (OverflowError, OSError, ValueError) as exc:
        raise AdapterError(f"invalid epoch timestamp: {seconds}") from exc


def _parse_status(event: dict[str, Any]) -> int:
    raw = pick(event, STATUS_ALIASES)
    if raw is None:
        return 0
    if isinstance(raw, bool):
        raise AdapterError("status must be an integer")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, float) and raw.is_integer():
        return int(raw)
    if isinstance(raw, str):
        try:
            return int(raw.strip())
        except ValueError as exc:
            raise AdapterError(f"status must be an integer, got {raw!r}") from exc
    raise AdapterError(f"status must be an integer, got {raw!r}")


def _is_ip_literal(value: str) -> bool:
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    elif candidate.count(":") == 1:
        host, _, port = candidate.partition(":")
        if port.isdigit():
            candidate = host
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return False
    return True


def extract_entities(event: dict[str, Any], src_ip: str) -> list[dict[str, str]]:
    """Build the canonical WAF entity list: ip -> host -> user."""

    entities = [{"type": "ip", "value": src_ip, "role": "source"}]

    host = pick(event, HOST_ALIASES)
    if isinstance(host, str):
        host = host.strip()
    if isinstance(host, str) and host and not _is_ip_literal(host):
        entities.append({"type": "host", "value": host, "role": "target"})

    user = pick(event, ("user",))
    if isinstance(user, str):
        user = user.strip()
    if isinstance(user, str) and user:
        entities.append({"type": "user", "value": user, "role": "actor"})

    return entities


def _mentions_attack_family(message: str) -> bool:
    lowered = message.lower()
    return any(marker in lowered for marker in ATTACK_FAMILY_KEYWORDS)


def severity_for(
    action: str,
    status_code: int,
    rule_msg: str = "",
    default_severity: str | None = None,
) -> str:
    """Map WAF action/status/message to the frozen local severity enum."""

    if default_severity is not None and default_severity not in SEVERITIES:
        raise AdapterError(
            f"default severity must be one of {sorted(SEVERITIES)}"
        )
    if action in ("block", "deny"):
        return "critical" if 500 <= status_code <= 599 else "high"
    if _mentions_attack_family(rule_msg):
        return "medium"
    return default_severity or "low"


def dedup_key_for(
    rule_id: str,
    src_ip: str,
    canonical_ts: str,
    method: str,
    path: str,
) -> str:
    """Return ``waf:<rule>:<ip>:<ts>:<sha1(method|path)[:8]>``."""

    path_digest = hashlib.sha1(
        f"{method}|{path}".encode("utf-8")
    ).hexdigest()[:8]
    return f"waf:{rule_id}:{src_ip}:{canonical_ts}:{path_digest}"


def alert_id_for(dedup_key: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"soc-agent:waf:{dedup_key}"))


def validate_alert_contract(alert: dict[str, Any]) -> dict[str, Any]:
    """Fail fast when the adapter disagrees with the server enum whitelists."""

    if alert["source_type"] not in SOURCE_TYPES:
        raise AdapterError(
            f"source_type {alert['source_type']!r} not in {sorted(SOURCE_TYPES)}"
        )
    if alert["severity"] not in SEVERITIES:
        raise AdapterError(
            f"severity {alert['severity']!r} not in {sorted(SEVERITIES)}"
        )
    if alert["taint"] not in TAINTS:
        raise AdapterError(f"taint {alert['taint']!r} not in {sorted(TAINTS)}")
    if not isinstance(alert["source"], str) or not alert["source"].strip():
        raise AdapterError("source must be a non-empty string")

    for index, entity in enumerate(alert["entities"]):
        if entity["type"] not in ENTITY_TYPES:
            raise AdapterError(
                f"entities[{index}].type {entity['type']!r} not in "
                f"{sorted(ENTITY_TYPES)}"
            )
        if entity["role"] not in ENTITY_ROLES:
            raise AdapterError(
                f"entities[{index}].role {entity['role']!r} not in "
                f"{sorted(ENTITY_ROLES)}"
            )
        if not isinstance(entity["value"], str) or not entity["value"].strip():
            raise AdapterError(f"entities[{index}].value must be non-empty")
    return alert


# ---------------------------------------------------------------------------
# normalization
# ---------------------------------------------------------------------------

def event_to_alert(
    event: dict[str, Any],
    *,
    line_number: int,
    input_name: str,
    source: str = DEFAULT_SOURCE,
    taint: str = DEFAULT_TAINT,
    raw_ref_base: str | None = None,
    default_severity: str | None = None,
) -> dict[str, Any]:
    """Convert one decoded WAF event into a local alert."""

    if not isinstance(event, dict):
        raise AdapterError("expected a JSON object")

    src_ip = pick(event, SRC_IP_ALIASES)
    if not isinstance(src_ip, str) or not src_ip.strip():
        raise AdapterError("missing src_ip (client_ip|src_ip|remote_addr)")
    src_ip = src_ip.strip()

    raw_ts = pick(event, TIMESTAMP_ALIASES)
    if raw_ts is None:
        raise AdapterError("missing timestamp (timestamp|ts|observed_at)")
    canonical_ts = normalize_timestamp(raw_ts)

    raw_rule = pick(event, RULE_ALIASES, allow_empty=True)
    rule_id = str(raw_rule).strip() if raw_rule is not None else ""
    if not rule_id:
        rule_id = "no_rule"

    raw_action = pick(event, ("action",), default=DEFAULT_ACTION)
    action = str(raw_action).strip().lower() if raw_action is not None else ""
    if action not in WAF_ACTIONS:
        action = DEFAULT_ACTION

    method_value = pick(event, ("method",), default="GET")
    method = str(method_value).strip() if method_value is not None else "GET"
    if not method:
        method = "GET"

    path_value = pick(event, PATH_ALIASES, default="/")
    path = str(path_value).strip() if path_value is not None else "/"
    if not path:
        path = "/"

    status_code = _parse_status(event)

    raw_msg = pick(event, RULE_MSG_ALIASES, allow_empty=True)
    rule_msg = str(raw_msg) if raw_msg is not None else ""

    severity = severity_for(action, status_code, rule_msg, default_severity)

    dedup_key = dedup_key_for(rule_id, src_ip, canonical_ts, method, path)
    raw_ref_base = raw_ref_base or f"waflog://{input_name}"
    raw_ref = f"{raw_ref_base.rstrip('#')}#{line_number}"

    rule_label = rule_id if rule_id != "no_rule" else "no rule"
    title = f"WAF {rule_label}: {method} {path}"[:512]
    decoded_path = unquote(path)
    status_label = str(status_code) if status_code else "unknown"
    description = f"{decoded_path} -> HTTP {status_label}"[:8000]

    alert = {
        "alert_id": alert_id_for(dedup_key),
        "source": source,
        "source_type": "waf",
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "severity": severity,
        "observed_at": canonical_ts,
        "entities": extract_entities(event, src_ip),
        "raw_ref": raw_ref,
        "dedup_key": dedup_key,
        "labels": {"sensor": "waf", "action": action},
        "taint": taint,
    }
    return validate_alert_contract(alert)


def load_alerts(
    input_path: Path | str,
    *,
    source: str = DEFAULT_SOURCE,
    taint: str = DEFAULT_TAINT,
    raw_ref_base: str | None = None,
    default_severity: str | None = None,
) -> list[dict[str, Any]]:
    """Parse a whole JSONL file before any output, so failure is all-or-nothing."""

    path = Path(input_path)
    alerts: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AdapterError(
                    f"{path}: line {line_number}: invalid JSON: {exc.msg}"
                ) from exc
            try:
                alerts.append(
                    event_to_alert(
                        event,
                        line_number=line_number,
                        input_name=path.name,
                        source=source,
                        taint=taint,
                        raw_ref_base=raw_ref_base,
                        default_severity=default_severity,
                    )
                )
            except AdapterError as exc:
                raise AdapterError(f"{path}: line {line_number}: {exc}") from exc
    return alerts


def write_alerts(output_path: Path | str, alerts: list[dict[str, Any]]) -> None:
    """Write deterministic canonical JSONL (no wall-clock fields)."""

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for alert in alerts:
            handle.write(
                json.dumps(
                    alert,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                )
                + "\n"
            )


# ---------------------------------------------------------------------------
# HTTP push
# ---------------------------------------------------------------------------

def push_alert(
    base_url: str,
    token: str,
    alert: dict[str, Any],
    timeout: float = 10.0,
) -> str:
    """POST one alert to ``/v1/alerts`` and return the case id."""

    url = base_url.rstrip("/") + "/v1/alerts"
    body = json.dumps(
        alert, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("Content-Type", "application/json")
    request.add_header("Content-Length", str(len(body)))

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise AdapterError(
            f"POST {url} failed for alert {alert['alert_id']}: "
            f"HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise AdapterError(f"POST {url} failed: {exc.reason}") from exc

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AdapterError(f"POST {url} returned invalid JSON") from exc
    case_id = payload.get("case_id")
    if not isinstance(case_id, str) or not case_id:
        raise AdapterError(f"POST {url} returned no case_id")
    return case_id


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert WAF JSONL logs into local alert-contract JSONL"
    )
    parser.add_argument("--in", dest="input", required=True, type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--push", metavar="BASE_URL")
    parser.add_argument("--token")
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    parser.add_argument("--raw-ref-base")
    parser.add_argument(
        "--default-severity",
        choices=sorted(SEVERITIES),
        help="severity for non-attack monitor/allow events instead of low",
    )
    parser.add_argument("--taint", choices=sorted(TAINTS), default=DEFAULT_TAINT)
    args = parser.parse_args(argv)

    if not args.out and not args.push:
        parser.error("one of --out or --push is required")
    if args.push and not args.token:
        parser.error("--token is required with --push")

    try:
        alerts = load_alerts(
            args.input,
            source=args.source,
            taint=args.taint,
            raw_ref_base=args.raw_ref_base,
            default_severity=args.default_severity,
        )
        if args.out:
            write_alerts(args.out, alerts)
        if args.push:
            for alert in alerts:
                print(push_alert(args.push, args.token, alert))
    except AdapterError as exc:
        print(f"waf adapter error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
