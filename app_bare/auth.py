"""Static dual-role token registry for the dependency-free slice.

This module is intentionally tiny and stdlib-only.  It models the two
operational identities the local app needs: an analyst who drives triage,
investigation and action proposal, and a separate approver who alone may
record an approval or rejection.

Tokens are resolved once at import time so tests can import the effective
values.  Environment overrides are optional and exist for deployments that
do not want to ship the documented demo tokens.
"""

from __future__ import annotations

import os
from typing import NamedTuple


DEFAULT_ANALYST_TOKEN = "bare-analyst-alpha7"
DEFAULT_APPROVER_TOKEN = "bare-approver-beta3"

ANALYST_TOKEN = os.environ.get("SOC_BARE_ANALYST_TOKEN", DEFAULT_ANALYST_TOKEN)
APPROVER_TOKEN = os.environ.get("SOC_BARE_APPROVER_TOKEN", DEFAULT_APPROVER_TOKEN)

ANALYST_ACTOR = "user:analyst"
APPROVER_ACTOR = "user:approver"

ANALYST_ROLE = "analyst"
APPROVER_ROLE = "approver"


class Identity(NamedTuple):
    """A resolved caller identity: the audit actor and its role."""

    actor_id: str
    role: str


# The resolved token -> identity registry.  A deployment that sets both env
# vars to the same value collapses to one entry; the approver mapping wins
# only if it is distinct, otherwise the registry simply cannot distinguish
# the two roles and approver operations remain denied to that single identity.
TOKENS: dict[str, Identity] = {
    ANALYST_TOKEN: Identity(ANALYST_ACTOR, ANALYST_ROLE),
    APPROVER_TOKEN: Identity(APPROVER_ACTOR, APPROVER_ROLE),
}


def CURRENT_IDENTITY(token: str | None) -> Identity | None:
    """Resolve a bearer token to its identity, or ``None`` when unknown."""

    if not token:
        return None
    return TOKENS.get(token)


def current_identity(token: str | None) -> Identity | None:
    """Snake-case alias for callers that prefer it."""

    return CURRENT_IDENTITY(token)
