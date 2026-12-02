"""Exception hierarchy for the AgentCore Shield SDK.

Every error here means "deny". Callers must not catch these and continue with a
default or anonymous identity.
"""

from __future__ import annotations


class ShieldError(Exception):
    """Base class for all SDK errors."""


class SecurityConfigurationError(ShieldError):
    """Raised at startup when a security-critical setting is missing or unsafe."""


class EndpointNotAllowedError(ShieldError):
    """Raised when a destination URL is not on the allowlist or targets a blocked address."""


class CredentialsUnavailableError(ShieldError):
    """Raised when no AWS credentials are available for signing."""


class AgentCardVerificationError(ShieldError):
    """Raised when an Agent Card signature is missing, malformed, or does not verify."""


class CanonicalizationError(ShieldError):
    """Raised when a value cannot be canonicalized under RFC 8785."""


class ScopeEscalationError(ShieldError):
    """Raised when a requested OAuth scope is outside the allowed ceiling."""


class OBOExchangeError(ShieldError):
    """Raised when the on-behalf-of token exchange does not return an access token."""


class NamespaceError(ShieldError):
    """Raised when a memory namespace template or value is unsafe."""


class A2UIValidationError(ShieldError):
    """Raised when an A2UI envelope violates the schema or security catalog.

    Attributes:
        code: Stable machine-readable error code. Contains no content from the envelope.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code


class AuthenticationError(ShieldError):
    """Raised when a request token is missing or invalid. The message carries no detail."""


class GatewayError(ShieldError):
    """Raised when a Gateway call is refused locally or fails."""


class DriftScoringError(ShieldError):
    """Raised when memory poisoning scoring cannot complete. Callers must deny the write."""
