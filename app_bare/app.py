#!/usr/bin/env python3
"""Local SOC-Agent application.

This is the runnable lightweight surface for the dependency-free deployment:
Python stdlib + SQLite + static UI.  It exposes the local bare-metal primitives over the
HTTP contract in ``openapi.yaml`` and serves the operator UI from ``web/``.

Run:
    python3 -m app_bare.app --db var/soc.db --seed-demo
    ./scripts/run_app.sh --seed-demo
"""

from __future__ import annotations

import argparse
import mimetypes
import os
import re
import sqlite3
import sys
import uuid
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import actions
from . import api_views
from . import cev
from . import db as db_backend
from . import firewall
from . import fp_registry
from . import server as core
from .scenario_runner import run_scenario

BASE_DIR = Path(__file__).resolve().parents[1]
WEB_DIR = BASE_DIR / "web"
VERSION = "0.3.0-local"
W4_SCENARIO = BASE_DIR / "scenarios" / "w4_excytin_38" / "scenario.json"
UUID_RE = r"[0-9a-fA-F-]{36}"
RESOLUTIONS = {"true_positive", "false_positive", "duplicate", "risk_accepted", "other"}
PRIORITIES = {"low", "normal", "high", "urgent"}
RISK_TIERS = {"L0", "L1", "L2", "L3"}
CLOSE_ALLOWED_STATUSES = {"triaged", "awaiting_approval", "contained", "needs_human"}
SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")


class LocalHandler(core.Handler):
    server_version = f"SOC-Agent/{VERSION}"

    # ---------- common helpers ----------

    def _actor(self) -> str:
        identity = getattr(self, "_identity", None)
        if identity is None:
            raise core.ValidationError("authentication required")
        return identity.actor_id

    def _idempotency_key(self, body: dict | None = None) -> str:
        value = (
            self.headers.get("Idempotency-Key")
            or self.headers.get("X-Idempotency-Key")
            or ""
        ).strip()
        if not value and body is not None:
            candidate = body.get("idempotency_key")
            if isinstance(candidate, str):
                value = candidate.strip()
        if not (8 <= len(value) <= 128):
            raise core.ValidationError("Idempotency-Key must be 8..128 characters")
        return value

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        trace_id: str,
        cache: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Request-ID", trace_id)
        self.send_header(
            "Cache-Control",
            "public, max-age=300" if cache else "no-store",
        )
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, relative: str, trace_id: str) -> None:
        relative = relative.lstrip("/")
        if relative in {"", "index.html"}:
            relative = "index.html"
        rel_path = Path(relative)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            self._error(404, "NOT_FOUND", "static asset not found", trace_id)
            return
        target = (WEB_DIR / rel_path).resolve()
        if target != WEB_DIR.resolve() and WEB_DIR.resolve() not in target.parents:
            self._error(404, "NOT_FOUND", "static asset not found", trace_id)
            return
        if not target.is_file():
            self._error(404, "NOT_FOUND", "static asset not found", trace_id)
            return
        content_type, _ = mimetypes.guess_type(str(target))
        if content_type is None:
            content_type = "application/octet-stream"
        if (
            content_type.startswith("text/")
            or content_type
            in {"application/javascript", "application/json", "image/svg+xml"}
        ) and "charset=" not in content_type:
            content_type += "; charset=utf-8"
        self._send_bytes(
            200,
            target.read_bytes(),
            content_type,
            trace_id,
            cache=not target.name.endswith(".html"),
        )

    def _require_case(self, conn: sqlite3.Connection, case_id: str) -> sqlite3.Row | None:
        return conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()

    def _action_error(self, exc: Exception, trace_id: str) -> None:
        if isinstance(exc, actions.ActionNotFound):
            self._error(404, "NOT_FOUND", str(exc), trace_id)
        elif isinstance(exc, actions.CaseClosed):
            self._error(409, "CONFLICT", "case is closed", trace_id)
        elif isinstance(exc, actions.IdempotencyConflict):
            self._error(409, "IDEMPOTENCY_CONFLICT", str(exc), trace_id)
        elif isinstance(exc, actions.InvalidTransition):
            self._error(409, "CONFLICT", str(exc), trace_id)
        elif isinstance(exc, actions.PolicyDenied):
            self._error(
                403,
                "POLICY_DENIED",
                exc.reason,
                trace_id,
                {"reason": exc.reason},
            )
        elif isinstance(exc, sqlite3.IntegrityError):
            self._error(409, "CONFLICT", "database constraint conflict", trace_id)
        else:
            self._error(422, "UNPROCESSABLE", str(exc), trace_id)

    # ---------- GET ----------

    def _route_get(self, trace_id: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"

        if path == "/healthz":
            try:
                conn = core.connect()
                try:
                    conn.execute("SELECT 1").fetchone()
                finally:
                    conn.close()
                self._send(
                    200,
                    {
                        "status": "ok",
                        "version": VERSION,
                        "time": core.now_iso(),
                        "db": "ok",
                    },
                    trace_id,
                )
            except sqlite3.Error as exc:
                self._error(500, "INTERNAL", f"database unavailable: {exc}", trace_id)
            return

        if path in {"/", "/index.html"}:
            self._serve_static("index.html", trace_id)
            return
        if path.startswith("/static/"):
            self._serve_static(f"static/{path[len('/static/'):]}", trace_id)
            return
        if not (path == "/v1" or path.startswith("/v1/")):
            self._error(404, "NOT_FOUND", "route not found", trace_id)
            return
        if not self._authorize("GET", path, trace_id):
            return

        match = re.fullmatch(rf"/v1/actions/({UUID_RE})", path)
        if match:
            self._get_action(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/graph", path)
        if match:
            self._get_graph(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/audit/verify", path)
        if match:
            self._verify_audit(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/report", path)
        if match:
            self._get_report(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})", path)
        if match:
            self._get_case_detail(trace_id, match.group(1))
            return

        super()._route_get(trace_id)

    def _get_case_detail(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            row = self._require_case(conn, case_id)
            if row is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            self._send(200, api_views.case_detail(conn, row), trace_id)
        finally:
            conn.close()

    def _get_action(self, trace_id: str, action_id: str) -> None:
        try:
            action_id = core.parse_uuid(action_id, "action_id")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            item = actions.get_action(conn, action_id)
            if item is None:
                self._error(404, "NOT_FOUND", "action not found", trace_id)
                return
            self._send(200, api_views.action_public(item), trace_id)
        finally:
            conn.close()

    def _get_graph(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            row = self._require_case(conn, case_id)
            if row is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            self._send(200, api_views.case_graph(conn, row), trace_id)
        finally:
            conn.close()

    def _verify_audit(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            if self._require_case(conn, case_id) is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            self._send(200, api_views.audit_verification(conn, case_id), trace_id)
        finally:
            conn.close()

    def _get_report(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        query = parse_qs(urlparse(self.path).query)
        output_format = query.get("format", ["json"])[0]
        if output_format not in {"json", "markdown"}:
            self._error(400, "VALIDATION_ERROR", "format must be json or markdown", trace_id)
            return
        conn = core.connect()
        try:
            row = self._require_case(conn, case_id)
            if row is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            report = api_views.case_report(conn, row)
            if output_format == "markdown":
                self._send_bytes(
                    200,
                    api_views.case_report_markdown(report).encode("utf-8"),
                    "text/markdown; charset=utf-8",
                    trace_id,
                )
            else:
                self._send(200, report, trace_id)
        finally:
            conn.close()

    # ---------- POST ----------

    def _route_post(self, trace_id: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if not self._authorize("POST", path, trace_id):
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/claims/({UUID_RE})/verify", path)
        if match:
            self._verify_claim(trace_id, match.group(1), match.group(2))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/triage", path)
        if match:
            self._triage_case(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/investigations", path)
        if match:
            self._start_investigation(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/actions", path)
        if match:
            self._propose_action(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/actions/({UUID_RE})/(approve|execute|rollback)", path)
        if match:
            action_id, operation = match.group(1), match.group(2)
            if operation == "approve":
                self._approve_action(trace_id, action_id)
            elif operation == "execute":
                self._execute_action(trace_id, action_id)
            else:
                self._rollback_action(trace_id, action_id)
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/fp-check", path)
        if match:
            self._fp_check(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/fp/({UUID_RE})/revoke", path)
        if match:
            self._fp_revoke(trace_id, match.group(1))
            return

        match = re.fullmatch(rf"/v1/cases/({UUID_RE})/close", path)
        if match:
            self._close_case(trace_id, match.group(1))
            return

        super()._route_post(trace_id)

    def _verify_claim(self, trace_id: str, case_id: str, claim_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
            claim_id = core.parse_uuid(claim_id, "claim_id")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            if self._require_case(conn, case_id) is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            claim = conn.execute(
                "SELECT * FROM claims WHERE claim_id = ? AND case_id = ?",
                (claim_id, case_id),
            ).fetchone()
            if claim is None:
                self._error(404, "NOT_FOUND", "claim not found", trace_id)
                return
            cev.verify_claim(conn, claim_id, trace_id)
            updated = conn.execute(
                "SELECT * FROM claims WHERE claim_id = ?", (claim_id,)
            ).fetchone()
            self._send(200, api_views.claim_dict(conn, updated), trace_id)
        except ValueError as exc:
            self._error(422, "UNPROCESSABLE", str(exc), trace_id)
        finally:
            conn.close()

    def _read_optional_json(self) -> object:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        return self._read_json()

    def _triage_case(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
            body = self._read_optional_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            extra = set(body) - {"priority"}
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            priority = body.get("priority")
            if priority is not None and (
                not isinstance(priority, str) or priority not in PRIORITIES
            ):
                raise core.ValidationError("priority must be low, normal, high or urgent")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_case(conn, case_id)
            if row is None:
                conn.execute("ROLLBACK")
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            if row["status"] != "new":
                conn.execute("ROLLBACK")
                self._error(
                    409,
                    "CONFLICT",
                    f"triage not allowed from status {row['status']}",
                    trace_id,
                )
                return
            updated = conn.execute(
                "UPDATE cases SET status = 'triaged', updated_at = ?, "
                "state_version = state_version + 1 WHERE id = ? AND status = 'new'",
                (core.now_iso(), case_id),
            )
            if updated.rowcount != 1:
                conn.execute("ROLLBACK")
                self._error(409, "CONFLICT", "case state changed", trace_id)
                return
            core.append_audit(
                conn,
                case_id,
                trace_id,
                self._actor(),
                "case.status_changed",
                {
                    "from": "new",
                    "to": "triaged",
                    "trigger": "triage",
                    "priority": priority,
                },
            )
            conn.execute("COMMIT")
            new_row = self._require_case(conn, case_id)
            self._send(202, core.case_dict(conn, new_row), trace_id)
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _start_investigation(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
            body = self._read_optional_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            extra = set(body) - {"focus_claim_id", "max_steps"}
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            focus_claim_id = body.get("focus_claim_id")
            if focus_claim_id is not None:
                focus_claim_id = core.parse_uuid(focus_claim_id, "focus_claim_id")
            max_steps = body.get("max_steps", 12)
            if isinstance(max_steps, bool) or not isinstance(max_steps, int):
                raise core.ValidationError("max_steps must be an integer")
            if not 1 <= max_steps <= 12:
                raise core.ValidationError("max_steps must be 1..12")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_case(conn, case_id)
            if row is None:
                conn.execute("ROLLBACK")
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            if row["status"] != "triaged":
                conn.execute("ROLLBACK")
                self._error(
                    409,
                    "CONFLICT",
                    f"investigation not allowed from status {row['status']}",
                    trace_id,
                )
                return
            updated = conn.execute(
                "UPDATE cases SET status = 'investigating', updated_at = ?, "
                "state_version = state_version + 1 WHERE id = ? AND status = 'triaged'",
                (core.now_iso(), case_id),
            )
            if updated.rowcount != 1:
                conn.execute("ROLLBACK")
                self._error(409, "CONFLICT", "case state changed", trace_id)
                return
            core.append_audit(
                conn,
                case_id,
                trace_id,
                self._actor(),
                "case.status_changed",
                {
                    "from": "triaged",
                    "to": "investigating",
                    "trigger": "investigation",
                    "focus_claim_id": focus_claim_id,
                    "max_steps": max_steps,
                },
            )
            conn.execute("COMMIT")
            new_row = self._require_case(conn, case_id)
            self._send(202, core.case_dict(conn, new_row), trace_id)
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _propose_action(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
            body = self._read_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            allowed = {
                "claim_id",
                "action_type",
                "risk_tier",
                "target",
                "params",
                "rollback_plan",
                "idempotency_key",
            }
            extra = set(body) - allowed
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            claim_id = core.parse_uuid(body.get("claim_id"), "claim_id")
            action_type = body.get("action_type")
            if not isinstance(action_type, str) or not action_type.strip() or len(action_type) > 128:
                raise core.ValidationError("action_type must be 1..128 characters")
            risk_tier = body.get("risk_tier")
            if risk_tier not in RISK_TIERS:
                raise core.ValidationError("risk_tier must be L0, L1, L2 or L3")
            target = body.get("target")
            if not isinstance(target, dict):
                raise core.ValidationError("target must be an object")
            if set(target) != {"type", "value"}:
                raise core.ValidationError("target accepts only type and value")
            target_type = target.get("type")
            target_value = target.get("value")
            if not isinstance(target_type, str) or not target_type.strip():
                raise core.ValidationError("target.type is required")
            if not isinstance(target_value, str) or not target_value.strip():
                raise core.ValidationError("target.value is required")
            if len(target_value) > 512:
                raise core.ValidationError("target.value exceeds 512 characters")
            params = body.get("params", {})
            if not isinstance(params, dict):
                raise core.ValidationError("params must be an object")
            rollback_plan = body.get("rollback_plan")
            if rollback_plan is not None and not isinstance(rollback_plan, dict):
                raise core.ValidationError("rollback_plan must be an object or null")
            spec = {
                "claim_id": claim_id,
                "action_type": action_type.strip(),
                "risk_tier": risk_tier,
                "target": {"type": target_type.strip(), "value": target_value.strip()},
                "params": params,
                "rollback_plan": rollback_plan,
                "requested_by": self._actor(),
                "idempotency_key": self._idempotency_key(body),
            }
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return

        conn = core.connect()
        try:
            item = actions.propose_action(conn, case_id, spec, trace_id)
            self._send(201, api_views.action_public(item), trace_id)
        except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
            self._action_error(exc, trace_id)
        finally:
            conn.close()

    def _approve_action(self, trace_id: str, action_id: str) -> None:
        try:
            action_id = core.parse_uuid(action_id, "action_id")
            body = self._read_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            allowed = {
                "decision",
                "reason",
                "evidence_snapshot_hash",
                "false_positive_registration",
            }
            extra = set(body) - allowed
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            decision = body.get("decision")
            if decision not in {"approved", "rejected"}:
                raise core.ValidationError("decision must be approved or rejected")
            reason = body.get("reason")
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
                raise core.ValidationError("reason must be 1..2000 characters")
            snapshot = body.get("evidence_snapshot_hash")
            if not isinstance(snapshot, str) or not SHA256_RE.fullmatch(snapshot):
                raise core.ValidationError("evidence_snapshot_hash is invalid")
            registration = body.get("false_positive_registration")
            if registration is not None:
                if not isinstance(registration, dict):
                    raise core.ValidationError(
                        "false_positive_registration must be an object or null"
                    )
                extra = set(registration) - {"ttl_seconds"}
                if extra:
                    raise core.ValidationError(f"unknown fields: {sorted(extra)}")
                ttl = registration.get("ttl_seconds")
                if isinstance(ttl, bool) or not isinstance(ttl, int):
                    raise core.ValidationError(
                        "false_positive_registration.ttl_seconds must be an integer"
                    )
                if not 60 <= ttl <= 604800:
                    raise core.ValidationError(
                        "false_positive_registration.ttl_seconds must be "
                        "within 60..604800"
                    )
            approver = self._actor()
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return

        conn = core.connect()
        try:
            item = actions.approve_action(
                conn,
                action_id,
                approver=approver,
                decision=decision,
                evidence_snapshot_hash=snapshot,
                reason=reason,
                trace_id=trace_id,
            )
            # Security invariant (禁止 AI 自动标注): registration rides ONLY on
            # an approver-gated rejection; analyst/agent tokens get 403 upstream.
            fp_verdict_id: str | None = None
            if decision == "rejected" and registration is not None:
                approval = item.get("approval") or {}
                registry_result = fp_registry.register_false_positive(
                    conn,
                    case_id=item["case_id"],
                    action_id=action_id,
                    approval_id=approval["approval_id"],
                    approver=approver,
                    reason=reason,
                    ttl_seconds=registration["ttl_seconds"],
                    decided_at=approval.get("decided_at"),
                    trace_id=trace_id,
                )
                fp_verdict_id = registry_result["verdict_id"]
                item = actions.get_action(conn, action_id) or item
            payload = api_views.action_public(item)
            if fp_verdict_id is not None:
                payload["false_positive_verdict_id"] = fp_verdict_id
            self._send(200, payload, trace_id)
        except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
            self._action_error(exc, trace_id)
        finally:
            conn.close()

    def _fp_check(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
            body = self._read_optional_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            if body:
                raise core.ValidationError("request body must be empty")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            if self._require_case(conn, case_id) is None:
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            result = fp_registry.check_case(conn, case_id, trace_id)
            self._send(200, result, trace_id)
        except ValueError as exc:
            self._error(422, "UNPROCESSABLE", str(exc), trace_id)
        finally:
            conn.close()

    def _fp_revoke(self, trace_id: str, verdict_id: str) -> None:
        try:
            verdict_id = core.parse_uuid(verdict_id, "verdict_id")
            body = self._read_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            extra = set(body) - {"reason"}
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            reason = body.get("reason")
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
                raise core.ValidationError("reason must be 1..2000 characters")
            approver = self._actor()
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return
        conn = core.connect()
        try:
            verdict = fp_registry.revoke(
                conn,
                verdict_id,
                approver=approver,
                reason=reason,
                trace_id=trace_id,
            )
            self._send(200, {"verdict": verdict}, trace_id)
        except fp_registry.FPVerdictNotFound as exc:
            self._error(404, "NOT_FOUND", str(exc), trace_id)
        except ValueError as exc:
            self._error(422, "UNPROCESSABLE", str(exc), trace_id)
        finally:
            conn.close()

    def _execute_action(self, trace_id: str, action_id: str) -> None:
        try:
            action_id = core.parse_uuid(action_id, "action_id")
            body = self._read_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            extra = set(body) - {"dry_run"}
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            dry_run = body.get("dry_run", False)
            if not isinstance(dry_run, bool):
                raise core.ValidationError("dry_run must be a boolean")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return

        conn = core.connect()
        try:
            item = actions.execute_action(
                conn,
                action_id,
                actor=self._actor(),
                trace_id=trace_id,
                dry_run=dry_run,
            )
            # The action transaction is already committed here.  Actuation is
            # deliberately outside it: a firewall call must never hold a
            # SQLite write lock, and its outcome is recorded afterwards.
            if item.get("action_type") == "block_ip" and not item.get("dry_run_only"):
                result = firewall.actuate_block(
                    action_id=item["action_id"],
                    target=item.get("target"),
                    case_id=item["case_id"],
                    trace_id=trace_id,
                )
                payload = firewall.result_payload(result)
                if result.get("ok"):
                    core.append_audit(
                        conn,
                        item["case_id"],
                        trace_id,
                        self._actor(),
                        "action.actuated",
                        payload,
                    )
                else:
                    error_text = str(
                        result.get("error") or "firewall_actuation_failed"
                    )[:2000]
                    conn.execute(
                        "UPDATE actions SET status = 'failed', updated_at = ?, "
                        " error = ? WHERE action_id = ?",
                        (core.now_iso(), error_text, item["action_id"]),
                    )
                    core.append_audit(
                        conn,
                        item["case_id"],
                        trace_id,
                        self._actor(),
                        "action.actuated_failed",
                        payload,
                    )
                    refreshed = actions.get_action(conn, item["action_id"])
                    if refreshed is not None:
                        item = refreshed
            self._send(200, api_views.action_public(item), trace_id)
        except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
            self._action_error(exc, trace_id)
        finally:
            conn.close()

    def _rollback_action(self, trace_id: str, action_id: str) -> None:
        try:
            action_id = core.parse_uuid(action_id, "action_id")
            body = self._read_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            extra = set(body) - {"reason", "idempotency_key"}
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            reason = body.get("reason")
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
                raise core.ValidationError("reason must be 1..2000 characters")
            key = self._idempotency_key(body)
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return

        conn = core.connect()
        try:
            item = actions.rollback_action(
                conn,
                action_id,
                actor=self._actor(),
                reason=reason,
                idempotency_key=key,
                trace_id=trace_id,
            )
            # Deduplicated rollback replays must not repeat the external
            # side effect; the first successful rollback already removed it.
            if item.get("action_type") == "block_ip" and not item.get("deduplicated"):
                result = firewall.actuate_unblock(
                    action_id=item["action_id"],
                    target=item.get("target"),
                    case_id=item["case_id"],
                    trace_id=trace_id,
                )
                payload = firewall.result_payload(result)
                if result.get("ok"):
                    payload["note"] = "unblock"
                    core.append_audit(
                        conn,
                        item["case_id"],
                        trace_id,
                        self._actor(),
                        "action.actuated",
                        payload,
                    )
                else:
                    # Warning only: the rollback state itself stays successful.
                    core.append_audit(
                        conn,
                        item["case_id"],
                        trace_id,
                        self._actor(),
                        "action.unblocked_failed",
                        payload,
                    )
            self._send(200, api_views.action_public(item), trace_id)
        except (actions.ActionError, sqlite3.IntegrityError, ValueError) as exc:
            self._action_error(exc, trace_id)
        finally:
            conn.close()

    def _close_case(self, trace_id: str, case_id: str) -> None:
        try:
            case_id = core.parse_uuid(case_id, "case_id")
            body = self._read_json()
            if not isinstance(body, dict):
                raise core.ValidationError("request body must be a JSON object")
            allowed = {"resolution", "reason", "expected_state_version"}
            extra = set(body) - allowed
            if extra:
                raise core.ValidationError(f"unknown fields: {sorted(extra)}")
            resolution = body.get("resolution")
            if resolution not in RESOLUTIONS:
                raise core.ValidationError("resolution is invalid")
            reason = body.get("reason")
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 4000:
                raise core.ValidationError("reason must be 1..4000 characters")
            expected = body.get("expected_state_version")
            if not isinstance(expected, int) or isinstance(expected, bool) or expected < 1:
                raise core.ValidationError("expected_state_version must be an integer >= 1")
        except core.ValidationError as exc:
            self._error(400, "VALIDATION_ERROR", str(exc), trace_id)
            return

        conn = core.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._require_case(conn, case_id)
            if row is None:
                conn.execute("ROLLBACK")
                self._error(404, "NOT_FOUND", "case not found", trace_id)
                return
            if row["status"] == "closed":
                conn.execute("ROLLBACK")
                self._error(409, "CONFLICT", "case is already closed", trace_id)
                return
            if row["status"] not in CLOSE_ALLOWED_STATUSES:
                conn.execute("ROLLBACK")
                self._error(
                    409,
                    "CONFLICT",
                    f"close not allowed from status {row['status']}",
                    trace_id,
                )
                return
            current = int(row["state_version"])
            if current != expected:
                conn.execute("ROLLBACK")
                self._error(
                    409,
                    "CONFLICT",
                    "state_version mismatch",
                    trace_id,
                    {"expected": expected, "actual": current},
                )
                return
            timestamp = core.now_iso()
            updated = conn.execute(
                "UPDATE cases SET status = 'closed', resolution = ?, closed_at = ?, "
                "updated_at = ?, state_version = state_version + 1 "
                "WHERE id = ? AND state_version = ? AND status != 'closed'",
                (resolution, timestamp, timestamp, case_id, expected),
            )
            if updated.rowcount != 1:
                conn.execute("ROLLBACK")
                self._error(409, "CONFLICT", "case state changed", trace_id)
                return
            core.append_audit(
                conn,
                case_id,
                trace_id,
                self._actor(),
                "case.closed",
                {
                    "resolution": resolution,
                    "reason": reason,
                    "previous_state_version": expected,
                    "state_version": expected + 1,
                },
            )
            conn.execute("COMMIT")
            new_row = self._require_case(conn, case_id)
            self._send(200, api_views.case_detail(conn, new_row), trace_id)
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()


def seed_demo(db_path: Path | str) -> None:
    conn = core.connect(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) AS n FROM cases").fetchone()["n"]
    finally:
        conn.close()
    if count:
        return
    result = run_scenario(db_path, W4_SCENARIO)
    print(
        f"seeded demo case {result['case_id']} "
        f"({result['alerts']} alerts, {result['claims']} claims)",
        file=sys.stderr,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC-Agent local application")
    parser.add_argument(
        "--db",
        default=(os.environ.get("SOC_DB_URL") or "").strip()
        or os.environ.get("SOC_DB_PATH", str(BASE_DIR / "var" / "soc.db")),
        help="SQLite database path or PostgreSQL URL",
    )
    parser.add_argument("--host", default=os.environ.get("SOC_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SOC_PORT", "8080")))
    parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="seed the ExCyTIn sample pilot case when the database is empty",
    )
    args = parser.parse_args()

    core.DB_PATH = (
        args.db if db_backend.is_postgres_target(args.db) else Path(args.db)
    )
    core.init_full_db(core.DB_PATH)
    if args.seed_demo:
        seed_demo(core.DB_PATH)

    try:
        firewall.recover_pending()
    except Exception as exc:  # a firewall problem must never break startup
        print(f"firewall recovery skipped: {exc}", file=sys.stderr)

    httpd = ThreadingHTTPServer((args.host, args.port), LocalHandler)
    httpd.daemon_threads = True
    bound_host, bound_port = httpd.server_address[:2]
    print(
        f"SOC-Agent local app on http://{bound_host}:{bound_port} "
        f"db={core.DB_PATH} ui={WEB_DIR}",
        file=sys.stderr,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", file=sys.stderr)
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
