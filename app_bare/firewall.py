"""Opt-in firewall executor for ``block_ip`` actions.

The research prototype has always described its executor as simulated (see
``app_bare/actions.py``).  This module keeps that default and adds two opt-in
layers behind environment variables read *at call time* (never import time):

* ``SOC_FIREWALL_MODE``: ``simulated`` (default), ``dry-run`` or ``iptables``.
* ``SOC_FIREWALL_BIN``: firewall binary, default ``iptables``.
* ``SOC_FIREWALL_BAN_TTL_SECONDS``: default ``900``; ``0`` disables the
  automatic unblock timer.

Only ``block_ip`` is wired to this module.  ``notify``, ``open_ticket`` and
``quarantine_file`` remain simulated in v1.

Transaction boundary: an actuation runs *after* the SQLite transaction owned
by ``actions.execute_action`` / ``actions.rollback_action`` has committed.
This module performs no database writes on the synchronous path; the caller
records the outcome in the same connection it already holds.  The TTL thread
opens its own short-lived connection only to append the expiry audit event.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import threading
from collections.abc import Mapping
from typing import Any

from . import server as core

DEFAULT_MODE = "simulated"
DEFAULT_BIN = "iptables"
DEFAULT_TTL_SECONDS = 900
COMMAND_TIMEOUT_SECONDS = 10

_MODES = frozenset({"simulated", "dry-run", "iptables"})

_TIMERS: dict[str, threading.Timer] = {}
_TIMER_LOCK = threading.Lock()

_COMMENT_RE = re.compile(r"--comment\s+(\S+)")
_SOURCE_RE = re.compile(r"(?:^|\s)-s\s+(\S+)")


# ---------------------------------------------------------------------------
# dynamic configuration (read on every call so tests can vary env per call)
# ---------------------------------------------------------------------------

def _mode() -> str:
    value = (os.environ.get("SOC_FIREWALL_MODE") or DEFAULT_MODE).strip().lower()
    return value if value in _MODES else DEFAULT_MODE


def _binary() -> str:
    return (os.environ.get("SOC_FIREWALL_BIN") or DEFAULT_BIN).strip() or DEFAULT_BIN


def _ttl_seconds() -> int:
    raw = os.environ.get("SOC_FIREWALL_BAN_TTL_SECONDS")
    if raw is None or not raw.strip():
        return DEFAULT_TTL_SECONDS
    try:
        return max(0, int(raw.strip()))
    except ValueError:
        return DEFAULT_TTL_SECONDS


# ---------------------------------------------------------------------------
# command construction / validation
# ---------------------------------------------------------------------------

def _marker(action_id: str) -> str:
    return f"soc-agent:{str(action_id)[:8]}"


def _validate_ip(target: Any) -> str:
    raw = target.get("value") if isinstance(target, Mapping) else None
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("missing_target_ip")
    value = raw.strip()
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError(f"invalid_ip: {value}") from exc
    return value


def _build_command(binary: str, verb: str, ip: str, marker: str) -> list[str]:
    """Build an argv list; the IP is never interpolated into a shell string."""
    return [
        binary,
        verb,
        "INPUT",
        "-s",
        ip,
        "-j",
        "DROP",
        "-m",
        "comment",
        "--comment",
        marker,
    ]


def _run(command: list[str]) -> tuple[bool, str | None]:
    try:
        completed = subprocess.run(
            command,
            timeout=COMMAND_TIMEOUT_SECONDS,
            capture_output=True,
            text=True,
        )
    except Exception as exc:  # missing binary, timeout, permission denied, ...
        return False, f"exec_error: {exc}"
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        message = f"exit_{completed.returncode}"
        if detail:
            message = f"{message}: {detail[:2000]}"
        return False, message
    return True, None


def _base_result(
    mode: str, action_id: str, ip: str | None, ttl: int
) -> dict[str, Any]:
    return {
        "ok": True,
        "mode": mode,
        "action_id": str(action_id),
        "ip": ip,
        "ttl_seconds": ttl,
        "command": None,
        "error": None,
        "scheduled": False,
    }


def result_payload(result: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize an actuation result into the audit payload contract."""
    payload: dict[str, Any] = {
        "mode": result.get("mode"),
        "action_id": result.get("action_id"),
        "ip": result.get("ip"),
        "ttl_seconds": result.get("ttl_seconds", 0),
    }
    if result.get("command") is not None:
        payload["command"] = list(result["command"])
    if not result.get("ok"):
        payload["error"] = result.get("error") or "firewall_actuation_failed"
    return payload


# ---------------------------------------------------------------------------
# TTL unblock timer
# ---------------------------------------------------------------------------

def _schedule_unblock(
    *,
    action_id: str,
    ip: str,
    case_id: str | None,
    trace_id: str,
    ttl: int,
    marker: str,
    db_path: Any,
) -> None:
    def runner() -> None:
        try:
            _ttl_unblock(action_id, ip, case_id, trace_id, ttl, marker, db_path)
        finally:
            with _TIMER_LOCK:
                _TIMERS.pop(action_id, None)

    timer = threading.Timer(float(ttl), runner)
    timer.daemon = True
    with _TIMER_LOCK:
        previous = _TIMERS.pop(action_id, None)
        if previous is not None:
            previous.cancel()
        _TIMERS[action_id] = timer
    timer.start()


def _ttl_unblock(
    action_id: str,
    ip: str,
    case_id: str | None,
    trace_id: str,
    ttl: int,
    marker: str,
    db_path: Any,
) -> None:
    command = _build_command(_binary(), "-D", ip, marker)
    try:
        completed = subprocess.run(
            command,
            timeout=COMMAND_TIMEOUT_SECONDS,
            capture_output=True,
            text=True,
        )
    except Exception as exc:
        print(
            f"firewall: TTL unblock failed for {action_id}: {exc}",
            file=sys.stderr,
        )
        return
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip()
        print(
            f"firewall: TTL unblock for {action_id} exited "
            f"{completed.returncode}: {detail[:500]}",
            file=sys.stderr,
        )
        return
    if not case_id:
        return
    conn = None
    try:
        conn = core.connect(db_path)
        conn.execute("BEGIN IMMEDIATE")
        try:
            core.append_audit(
                conn,
                case_id,
                trace_id,
                "service:firewall",
                "action.actuated",
                {
                    "mode": "iptables",
                    "action_id": action_id,
                    "ip": ip,
                    "ttl_seconds": ttl,
                    "command": command,
                    "note": "ttl_expired",
                },
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
    except Exception as exc:
        print(
            f"firewall: TTL audit failed for {action_id}: {exc}",
            file=sys.stderr,
        )
    finally:
        if conn is not None:
            conn.close()


# ---------------------------------------------------------------------------
# public actuation API
# ---------------------------------------------------------------------------

def _actuate(
    verb: str,
    *,
    action_id: str,
    target: Any,
    case_id: str | None,
    trace_id: str,
    schedule: bool,
) -> dict[str, Any]:
    mode = _mode()
    ttl = _ttl_seconds()
    result = _base_result(mode, action_id, None, ttl)
    try:
        ip = _validate_ip(target)
    except ValueError as exc:
        result["ok"] = False
        result["error"] = str(exc)
        return result
    result["ip"] = ip

    if mode == "simulated":
        return result

    marker = _marker(action_id)
    command = _build_command(_binary(), verb, ip, marker)
    result["command"] = command

    if mode == "dry-run":
        return result

    ok, error = _run(command)
    result["ok"] = ok
    result["error"] = error
    if ok and schedule and ttl > 0 and case_id:
        try:
            _schedule_unblock(
                action_id=str(action_id),
                ip=ip,
                case_id=case_id,
                trace_id=trace_id,
                ttl=ttl,
                marker=marker,
                db_path=core.DB_PATH,
            )
            result["scheduled"] = True
        except Exception as exc:
            print(
                f"firewall: could not schedule unblock for {action_id}: {exc}",
                file=sys.stderr,
            )
    return result


def actuate_block(
    *,
    action_id: str,
    target: Any,
    case_id: str | None = None,
    trace_id: str = "firewall",
) -> dict[str, Any]:
    """Insert the action-keyed DROP rule (or simulate/dry-run it)."""
    return _actuate(
        "-I",
        action_id=action_id,
        target=target,
        case_id=case_id,
        trace_id=trace_id,
        schedule=True,
    )


def actuate_unblock(
    *,
    action_id: str,
    target: Any,
    case_id: str | None = None,
    trace_id: str = "firewall",
) -> dict[str, Any]:
    """Remove the exact action-keyed DROP rule (or simulate/dry-run it)."""
    return _actuate(
        "-D",
        action_id=action_id,
        target=target,
        case_id=case_id,
        trace_id=trace_id,
        schedule=False,
    )


# ---------------------------------------------------------------------------
# best-effort startup recovery
# ---------------------------------------------------------------------------

def _lookup_action(prefix: str) -> tuple[str | None, str | None]:
    conn = None
    try:
        conn = core.connect(core.DB_PATH)
        row = conn.execute(
            "SELECT action_id, case_id FROM actions "
            "WHERE CAST(action_id AS TEXT) LIKE ? ORDER BY created_at LIMIT 1",
            (f"{prefix}%",),
        ).fetchone()
        if row is None:
            return None, None
        return str(row["action_id"]), str(row["case_id"])
    except Exception:
        return None, None
    finally:
        if conn is not None:
            conn.close()


def recover_pending() -> int:
    """Re-arm TTL timers for marker-tagged rules after a restart.

    Uses ``iptables -S INPUT`` so the matching rule text is stable.  Every
    failure (missing binary, permission denied, parse error) is swallowed:
    server startup must never depend on a working firewall.
    """
    if _mode() != "iptables":
        return 0
    ttl = _ttl_seconds()
    if ttl <= 0:
        return 0
    try:
        completed = subprocess.run(
            [_binary(), "-S", "INPUT"],
            timeout=COMMAND_TIMEOUT_SECONDS,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            print("firewall: recovery scan skipped (non-zero exit)", file=sys.stderr)
            return 0
        armed = 0
        for line in completed.stdout.splitlines():
            if "soc-agent:" not in line:
                continue
            comment_match = _COMMENT_RE.search(line)
            source_match = _SOURCE_RE.search(line)
            if comment_match is None or source_match is None:
                continue
            marker = comment_match.group(1).strip("'\"")
            prefix = marker.split(":", 1)[1] if ":" in marker else marker
            ip_text = source_match.group(1).split("/", 1)[0]
            try:
                ipaddress.ip_address(ip_text)
            except ValueError:
                continue
            action_id, case_id = _lookup_action(prefix)
            _schedule_unblock(
                action_id=action_id or prefix,
                ip=ip_text,
                case_id=case_id,
                trace_id="firewall:recovery",
                ttl=ttl,
                marker=marker,
                db_path=core.DB_PATH,
            )
            armed += 1
        return armed
    except Exception as exc:
        print(f"firewall: recovery skipped ({exc})", file=sys.stderr)
        return 0
