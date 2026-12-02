"""Strands Agents SDK helpers for AgentCore Shield."""

from .a2a_card_jws import (
    JWSAgentCardSigner,
    JWSAgentCardVerifier,
    KmsES256Signer,
    LocalES256Signer,
    fetch_verified_card,
    public_key_from_kms,
)
from .a2a_sigv4 import SigV4A2AAuth, build_runtime_url
from .a2ui_strands_adapter import DEFAULT_CATALOG, SecurityCatalog, ShieldA2UIStrandsAgent
from .errors import (
    A2UIValidationError,
    AgentCardVerificationError,
    CredentialsUnavailableError,
    DriftScoringError,
    EndpointNotAllowedError,
    NamespaceError,
    OBOExchangeError,
    ScopeEscalationError,
    SecurityConfigurationError,
    ShieldError,
)
from .memory_namespace import is_within, resolve_namespace
from .obo_identity import AgentCoreOBOClient, OBOConfig, OBOToken, narrow_scopes
from .session_lock import SessionConcurrencyManager, derive_session_id
from .titan_drift import Decision, MemoryWrite, TitanV2DriftScorer, WriteRateTracker

__version__ = "0.1.0"

__all__ = [
    "A2UIValidationError",
    "AgentCardVerificationError",
    "AgentCoreOBOClient",
    "CredentialsUnavailableError",
    "DEFAULT_CATALOG",
    "Decision",
    "DriftScoringError",
    "EndpointNotAllowedError",
    "JWSAgentCardSigner",
    "JWSAgentCardVerifier",
    "KmsES256Signer",
    "LocalES256Signer",
    "MemoryWrite",
    "NamespaceError",
    "OBOConfig",
    "OBOExchangeError",
    "OBOToken",
    "ScopeEscalationError",
    "SecurityCatalog",
    "SecurityConfigurationError",
    "SessionConcurrencyManager",
    "ShieldA2UIStrandsAgent",
    "ShieldError",
    "SigV4A2AAuth",
    "TitanV2DriftScorer",
    "WriteRateTracker",
    "build_runtime_url",
    "derive_session_id",
    "fetch_verified_card",
    "is_within",
    "narrow_scopes",
    "public_key_from_kms",
    "resolve_namespace",
]
