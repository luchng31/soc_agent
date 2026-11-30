"""Reference HTTP gateway actuator for a lab WAF/EDR/AD gateway."""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from typing import Any

from .base import ActuationRequest, ActuationResult


class HttpGatewayActuator:
    name = "http-gateway"
    mode = "gateway"

    def __init__(
        self,
        base_url: str,
        *,
        token: str = "",
        hmac_secret: str = "",
        timeout: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.hmac_secret = hmac_secret
        self.timeout = timeout

    def supports(self, action_type: str) -> bool:
        return True

    def _headers(self, body: bytes, idempotency_key: str) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if self.hmac_secret:
            digest = hmac.new(
                self.hmac_secret.encode("utf-8"), body, hashlib.sha256
            ).hexdigest()
            headers["X-SOC-Signature"] = f"sha256={digest}"
        return headers

    def _post(
        self, path: str, payload: dict[str, Any], idempotency_key: str
    ) -> dict[str, Any]:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers=self._headers(body, idempotency_key),
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:1000]
            return {"ok": False, "error": f"http_{exc.code}: {detail}"}
        except Exception as exc:
            return {"ok": False, "error": f"gateway_error: {exc}"}

    def _request_payload(self, request: ActuationRequest) -> dict[str, Any]:
        return {
            "action_id": request.action_id,
            "action_type": request.action_type,
            "target": request.target,
            "params": request.params,
            "case_id": request.case_id,
            "trace_id": request.trace_id,
            "ttl_seconds": request.ttl_seconds,
            "dry_run": request.dry_run,
        }

    def _result(
        self, request: ActuationRequest, response: dict[str, Any]
    ) -> ActuationResult:
        return ActuationResult(
            ok=bool(response.get("ok", False)),
            adapter=self.name,
            mode=self.mode,
            action_id=request.action_id,
            target=dict(request.target),
            ttl_seconds=request.ttl_seconds,
            external_id=(
                str(response["external_id"])
                if response.get("external_id") is not None
                else None
            ),
            error=(
                str(response["error"]) if response.get("error") is not None else None
            ),
            details=(
                dict(response["details"])
                if isinstance(response.get("details"), dict)
                else {}
            ),
        )

    def apply(self, request: ActuationRequest) -> ActuationResult:
        response = self._post(
            "/v1/actuate",
            self._request_payload(request),
            request.idempotency_key,
        )
        return self._result(request, response)

    def rollback(self, request: ActuationRequest) -> ActuationResult:
        response = self._post(
            "/v1/actuate/rollback",
            self._request_payload(request),
            request.idempotency_key,
        )
        return self._result(request, response)

    def health(self) -> dict[str, Any]:
        headers = {}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(
            f"{self.base_url}/healthz", headers=headers, method="GET"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return {
                    "status": "ok" if response.status < 400 else "error",
                    "mode": self.mode,
                    "code": response.status,
                }
        except Exception as exc:
            return {"status": "error", "mode": self.mode, "error": str(exc)}
