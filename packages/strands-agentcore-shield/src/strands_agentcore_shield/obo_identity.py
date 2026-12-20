"""On-behalf-of identity for AgentCore: RFC 8693 token exchange and RFC 7523 JWT grant.

Flow for ``AgentCoreOBOClient.exchange``:

1. Check the user JWT claims (``iss``, ``aud``, ``exp``) against the configuration.
2. Narrow the requested scopes to the allowed ceiling.
3. ``bedrock-agentcore:GetWorkloadAccessTokenForJWT`` (user JWT to workload token).
4. ``bedrock-agentcore:GetResourceOauth2Token`` with ``oauth2Flow=ON_BEHALF_OF_TOKEN_EXCHANGE``
   and the narrowed scopes.

The JWT signature is validated by AgentCore in step 3 against the workload identity's
authorizer. The claim check in step 1 is defense in depth, not a replacement.

There is no default identity: a missing issuer or audience stops startup
(guard for the bug class of CVE-2026-103956, a Loom for AWS CVE).
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

from .errors import OBOExchangeError, ScopeEscalationError, SecurityConfigurationError

OAUTH2_FLOW_OBO = "ON_BEHALF_OF_TOKEN_EXCHANGE"
GrantType = Literal["TOKEN_EXCHANGE", "JWT_AUTHORIZATION_GRANT"]
_GRANT_TYPES = ("TOKEN_EXCHANGE", "JWT_AUTHORIZATION_GRANT")


def narrow_scopes(requested: Iterable[str], ceiling: Collection[str]) -> tuple[str, ...]:
    """Return the requested scopes, sorted, if all are within ``ceiling``.

    The request is denied instead of trimmed, so a caller never silently gets fewer
    scopes than it asked for, and never defaults to the full ceiling.

    Raises:
        ScopeEscalationError: If no scope is requested, a scope is blank, or any requested
            scope is not in ``ceiling``.
    """
    wanted = set(requested)
    if not wanted:
        raise ScopeEscalationError("no scopes requested")
    if any((not isinstance(s, str)) or not s.strip() or s != s.strip() or " " in s for s in wanted):
        raise ScopeEscalationError("invalid scope value")
    if not wanted <= set(ceiling):
        raise ScopeEscalationError("requested scope is outside the allowed ceiling")
    return tuple(sorted(wanted))


@dataclass(frozen=True)
class OBOConfig:
    """Validated configuration for ``AgentCoreOBOClient``.

    Attributes:
        issuer: Expected ``iss`` of user JWTs. Must be an https URL.
        audience: Expected ``aud`` of user JWTs.
        workload_name: AgentCore workload identity name.
        credential_provider_name: OAuth2 credential provider configured for on-behalf-of exchange.
        allowed_scopes: Scope ceiling. Requests beyond it are denied.
        grant_type: ``TOKEN_EXCHANGE`` (RFC 8693) or ``JWT_AUTHORIZATION_GRANT`` (RFC 7523).
            Must match the credential provider's ``OnBehalfOfTokenExchangeGrantType``.
        resource_audiences: Optional target audiences passed to the exchange.
    """

    issuer: str
    audience: str
    workload_name: str
    credential_provider_name: str
    allowed_scopes: frozenset[str]
    grant_type: GrantType = "TOKEN_EXCHANGE"
    resource_audiences: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Validate fields. Raises ``SecurityConfigurationError`` on any problem."""
        problems: list[str] = []
        parts = urlsplit(self.issuer or "")
        if not self.issuer or parts.scheme != "https" or not parts.hostname:
            problems.append("issuer must be an https URL")
        if not self.audience or not self.audience.strip():
            problems.append("audience is required")
        if not self.workload_name:
            problems.append("workload_name is required")
        if not self.credential_provider_name:
            problems.append("credential_provider_name is required")
        if not self.allowed_scopes:
            problems.append("allowed_scopes must not be empty")
        if self.grant_type not in _GRANT_TYPES:
            problems.append(f"grant_type must be one of {_GRANT_TYPES}")
        if problems:
            raise SecurityConfigurationError("; ".join(problems))


@dataclass(frozen=True)
class OBOToken:
    """Result of a successful exchange. The token is hidden from ``repr``."""

    access_token: str = field(repr=False)
    scopes: tuple[str, ...]


def _unverified_claims(jwt: str) -> dict[str, Any]:
    try:
        segment = jwt.split(".")[1]
        raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        claims = json.loads(raw)
    except (IndexError, ValueError):
        raise OBOExchangeError("user token is not a JWT") from None
    if not isinstance(claims, dict):
        raise OBOExchangeError("user token claims are malformed")
    return claims


class AgentCoreOBOClient:
    """Exchange a user JWT for a downstream token with narrowed scopes."""

    def __init__(self, config: OBOConfig, agentcore_client: Any, clock: Any = time.time) -> None:
        """Create the client.

        Args:
            config: A validated ``OBOConfig``.
            agentcore_client: A boto3 ``bedrock-agentcore`` client.
            clock: Returns the current epoch seconds. Injectable for tests.

        Raises:
            SecurityConfigurationError: If ``config`` is not an ``OBOConfig`` or the client is missing.
        """
        if not isinstance(config, OBOConfig):
            raise SecurityConfigurationError("a validated OBOConfig is required")
        if agentcore_client is None:
            raise SecurityConfigurationError("an AgentCore client is required")
        self._config = config
        self._client = agentcore_client
        self._clock = clock

    def _check_claims(self, user_jwt: str) -> None:
        claims = _unverified_claims(user_jwt)
        if claims.get("iss") != self._config.issuer:
            raise OBOExchangeError("user token issuer mismatch")
        aud = claims.get("aud")
        audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
        if self._config.audience not in audiences:
            raise OBOExchangeError("user token audience mismatch")
        exp = claims.get("exp")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or exp <= self._clock():
            raise OBOExchangeError("user token is expired or has no expiry")

    def exchange(self, user_jwt: str, requested_scopes: Iterable[str]) -> OBOToken:
        """Run the two-step exchange and return the downstream token.

        Raises:
            ScopeEscalationError: If the scopes are empty or outside the ceiling. No AWS call is made.
            OBOExchangeError: If the JWT claims do not match or no access token is returned.
        """
        scopes = narrow_scopes(requested_scopes, self._config.allowed_scopes)
        if not user_jwt:
            raise OBOExchangeError("user token is required")
        self._check_claims(user_jwt)

        workload = self._client.get_workload_access_token_for_jwt(
            workloadName=self._config.workload_name, userToken=user_jwt
        )
        workload_token = workload.get("workloadAccessToken")
        if not workload_token:
            raise OBOExchangeError("no workload access token returned")

        kwargs: dict[str, Any] = {
            "workloadIdentityToken": workload_token,
            "resourceCredentialProviderName": self._config.credential_provider_name,
            "scopes": list(scopes),
            "oauth2Flow": OAUTH2_FLOW_OBO,
        }
        if self._config.resource_audiences:
            kwargs["audiences"] = list(self._config.resource_audiences)
        result = self._client.get_resource_oauth2_token(**kwargs)
        token = result.get("accessToken")
        if not token:
            # An authorizationUrl means user consent is needed. This client never starts it.
            raise OBOExchangeError("exchange returned no access token")
        return OBOToken(access_token=token, scopes=scopes)

    async def aexchange(self, user_jwt: str, requested_scopes: Iterable[str]) -> OBOToken:
        """Async wrapper that runs ``exchange`` in a worker thread."""
        return await asyncio.to_thread(self.exchange, user_jwt, tuple(requested_scopes))
