"""Request identity: bearer token verification and the verified security context.

Needs the ``server`` extra (PyJWT). Every failure raises ``AuthenticationError`` with no
detail, so a caller cannot learn why a token was refused.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .errors import AuthenticationError, SecurityConfigurationError

SESSION_HEADER = "x-amzn-bedrock-agentcore-runtime-session-id"
MIN_SESSION_LENGTH = 33
_SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{32,255}")
_BEARER = re.compile(r"Bearer ([A-Za-z0-9._~+/=-]+)", re.IGNORECASE)
_MAX_TOKEN = 8192

KeyResolver = Callable[[str], Any]


def bearer_from_header(value: str | None) -> str:
    """Return the token from ``Authorization: Bearer <token>`` or raise ``AuthenticationError``."""
    match = _BEARER.fullmatch(value or "")
    if not match or len(match.group(1)) > _MAX_TOKEN:
        raise AuthenticationError("authentication failed")
    return match.group(1)


def validate_session_id(value: str | None) -> str:
    """Return the session ID if it is at least 33 valid characters, else raise ``ValueError``."""
    if not value or not _SESSION.fullmatch(value):
        raise ValueError("invalid session id")
    return value


@dataclass(frozen=True)
class SecurityContext:
    """Identity data derived from a verified JWT and server-side state.

    ``bearer_token`` is for on-behalf-of exchange only. It is excluded from ``repr`` and
    from ``public_dict``, which is the only form that may reach ``forwardedProps``.
    """

    subject: str
    tenant_id: str
    scopes: frozenset[str]
    session_id: str
    mode: str
    request_id: str
    bearer_token: str = field(repr=False, default="")

    def public_dict(self) -> dict[str, Any]:
        """Return the non-secret fields for ``forwardedProps.shield``."""
        return {
            "sub": self.subject,
            "tenantId": self.tenant_id,
            "scopes": sorted(self.scopes),
            "sessionId": self.session_id,
            "mode": self.mode,
            "requestId": self.request_id,
        }


@dataclass(frozen=True)
class VerifiedClaims:
    """The claims the Supervisor uses from a verified JWT."""

    subject: str
    tenant_id: str
    scopes: frozenset[str]


class JwksKeyResolver:
    """Resolve signing keys from a JWKS URI (cached by PyJWT)."""

    def __init__(self, jwks_uri: str) -> None:
        """Create a resolver. The URI must be https."""
        import jwt

        if urlsplit(jwks_uri).scheme != "https":
            raise SecurityConfigurationError("jwks_uri must be an https URL")
        self._client = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=300, timeout=5)

    def __call__(self, token: str) -> Any:
        """Return the public key that signed ``token``."""
        return self._client.get_signing_key_from_jwt(token).key


class JwtVerifier:
    """Verify access tokens: signature, ``iss``, the audience, ``exp``, ``sub``, and tenant.

    The audience is the ``aud`` claim. A Cognito access token has no ``aud`` (Cognito does not let a trigger add it):
    it names the app client in ``client_id`` and says ``token_use: access``, so that pair is accepted instead
    (first live run). A token with an ``aud`` that does not match is refused even if ``client_id`` matches.
    """

    def __init__(
        self,
        issuer: str,
        audience: str,
        key_resolver: KeyResolver,
        tenant_claim: str = "tenant_id",
        algorithms: tuple[str, ...] = ("RS256", "ES256"),
        leeway_seconds: int = 30,
    ) -> None:
        """Create a verifier.

        Raises:
            SecurityConfigurationError: If the issuer is not an https URL, the audience is
                empty, or ``key_resolver`` is missing. There is no default identity.
        """
        if urlsplit(issuer or "").scheme != "https" or not urlsplit(issuer).hostname:
            raise SecurityConfigurationError("issuer must be an https URL")
        if not audience or not audience.strip():
            raise SecurityConfigurationError("audience is required")
        if key_resolver is None or not algorithms or "none" in {a.lower() for a in algorithms}:
            raise SecurityConfigurationError("a key resolver and signed algorithms are required")
        self._issuer = issuer
        self._audience = audience
        self._resolver = key_resolver
        self._tenant_claim = tenant_claim
        self._algorithms = list(algorithms)
        self._leeway = leeway_seconds

    def verify(self, token: str) -> VerifiedClaims:
        """Verify ``token`` and return its claims. Raises ``AuthenticationError`` on any problem."""
        import jwt

        try:
            claims = jwt.decode(
                token,
                key=self._resolver(token),
                algorithms=self._algorithms,
                issuer=self._issuer,
                leeway=self._leeway,
                options={"require": ["exp", "iss", "sub"], "verify_aud": False},
            )
        except Exception:  # noqa: BLE001 - any failure, including key lookup and network errors, is a denial
            raise AuthenticationError("authentication failed") from None
        if not _audience_matches(claims, self._audience):
            raise AuthenticationError("authentication failed")
        subject = claims.get("sub")
        tenant = claims.get(self._tenant_claim)
        if not isinstance(subject, str) or not subject or not isinstance(tenant, str) or not tenant:
            raise AuthenticationError("authentication failed")
        return VerifiedClaims(subject=subject, tenant_id=tenant, scopes=_scopes(claims))

    async def averify(self, token: str) -> VerifiedClaims:
        """Run ``verify`` in a worker thread (key lookup can block)."""
        return await asyncio.to_thread(self.verify, token)


def _audience_matches(claims: Mapping[str, Any], audience: str) -> bool:
    """True if ``aud`` holds ``audience``, or, without ``aud``, a Cognito access token names it in ``client_id``."""
    if "aud" in claims:
        aud = claims["aud"]
        values = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        return audience in [v for v in values if isinstance(v, str)]
    return claims.get("token_use") == "access" and claims.get("client_id") == audience


def _scopes(claims: Mapping[str, Any]) -> frozenset[str]:
    raw = claims.get("scope")
    if isinstance(raw, str):
        return frozenset(raw.split())
    scp = claims.get("scp")
    if isinstance(scp, list):
        return frozenset(s for s in scp if isinstance(s, str) and s)
    return frozenset()
