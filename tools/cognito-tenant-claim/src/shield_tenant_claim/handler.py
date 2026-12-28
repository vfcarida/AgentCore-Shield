"""Cognito pre token generation trigger (event version V2_0): the tenant claim.

The interceptors, the Cedar tenant rules and the approval API read the tenant from the ``tenant_id`` claim of the
access token. Cognito puts no custom attribute into an access token by itself, so without this trigger every tool
call is refused (first live run). The trigger copies the user attribute ``custom:tenant_id`` into the access token
and the ID token.

The attribute is set by an administrator. The app client cannot write it (``write_attributes`` leaves it out), so a
user cannot choose a tenant. A user without the attribute, or with a value that is not a safe identifier, gets no
claim: the token is still issued, and every tenant-scoped call is then denied.

Environment: ``TENANT_CLAIM`` (default ``tenant_id``) and ``TENANT_ATTRIBUTE`` (default ``custom:tenant_id``).
"""

from __future__ import annotations

import logging
import os
import re
from typing import Any

LOG = logging.getLogger("shield.tenant_claim")
LOG.setLevel(logging.INFO)

# The same rule as strands_agentcore_shield.memory_namespace.validate_value: one safe path segment.
_SAFE = re.compile(r"[A-Za-z0-9_.-]{1,128}")


def tenant_of(event: Any, attribute: str) -> str | None:
    """Return the tenant attribute of the user in ``event`` if it is a safe identifier, else None."""
    request = event.get("request") if isinstance(event, dict) else None
    attributes = request.get("userAttributes") if isinstance(request, dict) else None
    value = attributes.get(attribute) if isinstance(attributes, dict) else None
    if not isinstance(value, str) or not _SAFE.fullmatch(value) or value in (".", ".."):
        return None
    return value


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Add the tenant claim to the access and ID tokens. Never raises: a failure issues a token without the claim."""
    claim = os.environ.get("TENANT_CLAIM", "tenant_id")
    attribute = os.environ.get("TENANT_ATTRIBUTE", "custom:tenant_id")
    source = event.get("triggerSource") if isinstance(event, dict) else None
    try:
        tenant = tenant_of(event, attribute)
        if tenant is None:
            # No user name, sub or attribute value in the log.
            LOG.warning("no usable tenant attribute; the token has no tenant claim", extra={"event": "tenant_missing", "reason": str(source)})
            return event
        claims = {claim: tenant}
        response = event.setdefault("response", {})
        response["claimsAndScopeOverrideDetails"] = {
            "accessTokenGeneration": {"claimsToAddOrOverride": claims},
            "idTokenGeneration": {"claimsToAddOrOverride": claims},
        }
        return event
    except Exception as exc:  # noqa: BLE001 - a broken trigger must not block sign-in; the missing claim fails closed later
        LOG.error("tenant claim failed", extra={"event": "tenant_claim_error", "error_type": type(exc).__name__})
        return event
