"""Bearer-token, password-login and cookie-session authentication for the target stack.

In password mode humans log in with a configured username/password and receive
a signed HttpOnly session cookie, while AI/service callers use a static service
token.  The static, jwt, oidc and hybrid modes remain available for lab/tests.
Authorization is always re-checked in the API; the UI is never the authority.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import Settings
from .errors import ApiError

logger = logging.getLogger("soc_agent.w6.auth")

SESSION_COOKIE = "soc_session"

ANALYST = "analyst"
APPROVER = "approver"
ADMIN = "admin"
SERVICE = "service"

KNOWN_ROLES = frozenset({ANALYST, APPROVER, ADMIN, SERVICE})
READ_ROLES = frozenset({ANALYST, APPROVER, ADMIN, SERVICE})
ANALYST_ROLES = frozenset({ANALYST, ADMIN})
APPROVER_ROLES = frozenset({APPROVER, ADMIN})
ADMIN_ROLES = frozenset({ADMIN})
SERVICE_ROLES = frozenset({SERVICE, ADMIN})
ALERT_ROLES = frozenset({ANALYST, ADMIN, SERVICE})
TRIAGE_ROLES = frozenset({ANALYST, ADMIN, SERVICE})
EXECUTOR_ROLES = frozenset({ADMIN, SERVICE})
INVESTIGATION_ROLES = frozenset({ANALYST, APPROVER, ADMIN, SERVICE})

CASE_READ = "case:read"
CASE_WRITE = "case:write"
CASE_ASSIGN = "case:assign"
CASE_COMMENT = "case:comment"
ACTION_PROPOSE = "action:propose"
ACTION_APPROVE = "action:approve"
ACTION_EXECUTE = "action:execute"
AGENT_RUN = "agent:run"
METRICS_READ = "metrics:read"
ADMIN_MANAGE = "admin:manage"

ALL_PERMISSIONS = frozenset(
    {
        CASE_READ,
        CASE_WRITE,
        CASE_ASSIGN,
        CASE_COMMENT,
        ACTION_PROPOSE,
        ACTION_APPROVE,
        ACTION_EXECUTE,
        AGENT_RUN,
        METRICS_READ,
        ADMIN_MANAGE,
    }
)
ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    ANALYST: frozenset(
        {
            CASE_READ,
            CASE_WRITE,
            CASE_ASSIGN,
            CASE_COMMENT,
            ACTION_PROPOSE,
            AGENT_RUN,
            METRICS_READ,
        }
    ),
    APPROVER: frozenset(
        {CASE_READ, CASE_COMMENT, ACTION_APPROVE, METRICS_READ}
    ),
    ADMIN: ALL_PERMISSIONS,
    SERVICE: frozenset(
        {
            CASE_READ,
            CASE_COMMENT,
            ACTION_PROPOSE,
            ACTION_EXECUTE,
            AGENT_RUN,
            METRICS_READ,
        }
    ),
}


def permissions_for(role: str) -> frozenset[str]:
    return ROLE_PERMISSIONS.get(role, frozenset())


@dataclass(frozen=True)
class Identity:
    actor_id: str
    role: str
    source: str = "static"


bearer = HTTPBearer(auto_error=False)


def _static_registry(settings: Settings) -> dict[str, Identity]:
    registry: dict[str, Identity] = {}
    entries = (
        (settings.service_token, "service:worker", SERVICE),
        (settings.analyst_token, "user:analyst", ANALYST),
        (settings.approver_token, "user:approver", APPROVER),
        (settings.admin_token, "user:admin", ADMIN),
    )
    for token, actor, role in entries:
        if token:
            registry[token] = Identity(actor_id=actor, role=role, source="static")
    return registry


def _service_identity(settings: Settings, token: str) -> Identity | None:
    if not settings.service_token or not token:
        return None
    if not hmac.compare_digest(token, settings.service_token):
        return None
    return Identity(actor_id="service:worker", role=SERVICE, source="static")


def verify_human_credentials(
    settings: Settings, username: str, password: str
) -> Identity | None:
    if not settings.verify_human_password(username, password):
        return None
    return Identity(
        actor_id=f"user:{settings.human_username}", role=ADMIN, source="password"
    )


def _jwt_identity(settings: Settings, token: str) -> Identity | None:
    if not settings.jwt_secret:
        return None
    decode_kwargs: dict[str, Any] = {
        "algorithms": [settings.jwt_algorithm],
    }
    if settings.jwt_audience:
        decode_kwargs["audience"] = settings.jwt_audience
    else:
        decode_kwargs["options"] = {"verify_aud": False}
    if settings.jwt_issuer:
        decode_kwargs["issuer"] = settings.jwt_issuer
    try:
        claims = jwt.decode(token, settings.jwt_secret, **decode_kwargs)
    except jwt.InvalidTokenError:
        return None
    role = str(claims.get("role") or "").strip().lower()
    if role not in KNOWN_ROLES:
        roles = claims.get("roles")
        if isinstance(roles, list) and roles:
            role = str(roles[0]).strip().lower()
    if role not in KNOWN_ROLES:
        return None
    subject = str(claims.get("sub") or claims.get("preferred_username") or "").strip()
    actor = str(claims.get("actor") or (f"user:{subject}" if subject else "")).strip()
    if not actor:
        return None
    return Identity(actor_id=actor, role=role, source="jwt")


def _oidc_role_map(settings: Settings) -> dict[str, str]:
    try:
        value = json.loads(settings.oidc_role_map or "{}")
    except (TypeError, ValueError):
        return {}
    if not isinstance(value, dict):
        return {}
    mapping: dict[str, str] = {}
    for raw_key, raw_role in value.items():
        role = str(raw_role).strip().lower()
        if role in KNOWN_ROLES:
            mapping[str(raw_key).strip().lower()] = role
    return mapping


def _claim_values(claims: dict[str, Any], claim_name: str) -> list[str]:
    value = claims.get(claim_name)
    if value is None and claim_name != "roles":
        value = claims.get("roles")
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value]
    return []


def _oidc_role(settings: Settings, claims: dict[str, Any]) -> str:
    mapping = _oidc_role_map(settings)
    for raw in _claim_values(claims, settings.oidc_role_claim):
        key = raw.strip().lower()
        if key in mapping:
            return mapping[key]
        if key in KNOWN_ROLES:
            return key
    return ""


def _oidc_identity(settings: Settings, token: str) -> Identity | None:
    if not settings.oidc_enabled:
        return None
    decode_kwargs: dict[str, Any] = {
        "algorithms": [settings.oidc_algorithm],
    }
    if settings.oidc_audience:
        decode_kwargs["audience"] = settings.oidc_audience
    else:
        decode_kwargs["options"] = {"verify_aud": False}
    if settings.oidc_issuer:
        decode_kwargs["issuer"] = settings.oidc_issuer
    try:
        if settings.oidc_jwks_url:
            jwk_client = jwt.PyJWKClient(
                settings.oidc_jwks_url, cache_keys=True
            )
            key: Any = jwk_client.get_signing_key_from_jwt(token).key
        elif settings.oidc_hs256_secret:
            key = settings.oidc_hs256_secret
        else:
            return None
        claims = jwt.decode(token, key, **decode_kwargs)
    except Exception as exc:
        logger.info("OIDC token rejected: %s", exc)
        return None
    role = _oidc_role(settings, claims)
    if not role:
        return None
    subject = str(
        claims.get("sub") or claims.get("preferred_username") or ""
    ).strip()
    actor = str(
        claims.get("actor") or (f"user:{subject}" if subject else "")
    ).strip()
    if not actor:
        return None
    return Identity(actor_id=actor, role=role, source="oidc")


def _session_key(settings: Settings) -> bytes:
    return settings.session_secret.encode("utf-8")


def create_session(
    settings: Settings, identity: Identity, *, now: int | None = None
) -> str:
    if not settings.session_secret:
        raise ApiError(503, "SESSION_NOT_CONFIGURED", "SOC_SESSION_SECRET is not set")
    expires = int(now if now is not None else time.time()) + max(
        int(settings.session_ttl_seconds), 60
    )
    payload = json.dumps(
        {
            "actor_id": identity.actor_id,
            "role": identity.role,
            "exp": expires,
        },
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    encoded = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    signature = hmac.new(
        _session_key(settings), encoded.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return f"{encoded}.{signature}"


def parse_session(settings: Settings, value: str | None) -> Identity | None:
    if not settings.session_secret or not value or "." not in value:
        return None
    encoded, signature = value.rsplit(".", 1)
    expected = hmac.new(
        _session_key(settings), encoded.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return None
    try:
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        payload = json.loads(raw)
        expires = int(payload["exp"])
        actor = str(payload["actor_id"]).strip()
        role = str(payload["role"]).strip().lower()
    except (KeyError, TypeError, ValueError, binascii.Error, json.JSONDecodeError):
        return None
    if expires < int(time.time()) or role not in KNOWN_ROLES or not actor:
        return None
    return Identity(actor_id=actor, role=role, source="session")


def resolve_token(settings: Settings, token: str) -> Identity | None:
    if not token:
        return None
    mode = settings.auth_mode
    if mode == "password":
        return _service_identity(settings, token)
    if mode in {"static", "hybrid"}:
        identity = _static_registry(settings).get(token)
        if identity is not None:
            return identity
    if mode in {"jwt", "hybrid"}:
        identity = _jwt_identity(settings, token)
        if identity is not None:
            return identity
    if mode in {"oidc", "hybrid"}:
        identity = _oidc_identity(settings, token)
        if identity is not None:
            return identity
    return None


def require_identity(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> Identity:
    settings: Settings = request.app.state.settings
    token = credentials.credentials.strip() if credentials else ""
    identity = resolve_token(settings, token)
    if identity is None:
        identity = parse_session(
            settings, request.cookies.get(SESSION_COOKIE)
        )
    if identity is None:
        raise ApiError(401, "UNAUTHORIZED", "authentication required")

    actor_header = (request.headers.get("X-Actor") or "").strip()
    if actor_header:
        if len(actor_header) > 128:
            raise ApiError(
                400, "VALIDATION_ERROR", "X-Actor must be 1..128 characters"
            )
        if actor_header != identity.actor_id:
            raise ApiError(
                403,
                "FORBIDDEN",
                "actor header does not match token identity",
            )
    request.state.identity = identity
    return identity


def require_roles(*allowed: str) -> Callable[..., Identity]:
    allowed_set = frozenset(allowed)

    def dependency(identity: Identity = Depends(require_identity)) -> Identity:
        if identity.role not in allowed_set:
            raise ApiError(
                403,
                "FORBIDDEN",
                f"role {identity.role} is not allowed for this operation",
            )
        return identity

    return dependency


require_read = require_roles(*READ_ROLES)
require_analyst = require_roles(*ANALYST_ROLES)
require_approver = require_roles(*APPROVER_ROLES)
require_admin = require_roles(*ADMIN_ROLES)
require_service = require_roles(*SERVICE_ROLES)
require_alert_ingest = require_roles(*ALERT_ROLES)
require_triage = require_roles(*TRIAGE_ROLES)
require_executor = require_roles(*EXECUTOR_ROLES)
require_investigation = require_roles(*INVESTIGATION_ROLES)


def require_permission(*names: str) -> Callable[..., Identity]:
    required = frozenset(names)

    def dependency(identity: Identity = Depends(require_identity)) -> Identity:
        missing = required - permissions_for(identity.role)
        if missing:
            raise ApiError(
                403,
                "FORBIDDEN",
                f"role {identity.role} lacks permission(s): "
                + ", ".join(sorted(missing)),
            )
        return identity

    return dependency
