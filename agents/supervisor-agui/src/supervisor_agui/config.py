"""Supervisor configuration, loaded from SSM Parameter Store at startup.

Parameter names are relative to ``SHIELD_SSM_PREFIX``. No secrets are stored here: the
card trust anchors are public keys.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from strands_agentcore_shield.errors import SecurityConfigurationError

REQUIRED_KEYS = (
    "issuer",
    "audience",
    "jwks_uri",
    "model_id",
    "mode_parameter_name",
    "obo_workload_name",
    "obo_credential_provider",
    "obo_allowed_scopes",
    "card_trusted_keys",
    "triage_runtime_arn",
    "policy_auditor_runtime_arn",
    "memory_forensics_runtime_arn",
    "action_executor_runtime_arn",
)
OPTIONAL_KEYS = ("red_mode_enabled", "obo_grant_type", "tenant_claim", "obo_resource_audiences")


def parse_trusted_keys(raw: str) -> dict[str, ec.EllipticCurvePublicKey]:
    """Parse ``{"<kid>": "<PEM public key>"}``. Every key must be P-256."""
    try:
        data = json.loads(raw)
        keys = {
            kid: serialization.load_pem_public_key(pem.encode("ascii")) for kid, pem in data.items()
        }
    except (ValueError, TypeError, AttributeError) as exc:
        raise SecurityConfigurationError("card_trusted_keys is not a JSON map of PEM public keys") from exc
    if not keys or not all(
        isinstance(k, ec.EllipticCurvePublicKey) and isinstance(k.curve, ec.SECP256R1) for k in keys.values()
    ):
        raise SecurityConfigurationError("card_trusted_keys must hold at least one P-256 public key")
    return keys  # type: ignore[return-value]


@dataclass(frozen=True)
class SupervisorConfig:
    """Validated Supervisor settings."""

    region: str
    issuer: str
    audience: str
    jwks_uri: str
    model_id: str
    mode_parameter_name: str
    red_mode_enabled: bool
    tenant_claim: str
    obo_workload_name: str
    obo_credential_provider: str
    obo_allowed_scopes: frozenset[str]
    obo_grant_type: str
    obo_resource_audiences: tuple[str, ...]
    card_trusted_keys: Mapping[str, ec.EllipticCurvePublicKey]
    runtime_arns: Mapping[str, str]

    @classmethod
    def from_ssm(cls, values: Mapping[str, str], region: str) -> SupervisorConfig:
        """Build the config from loaded SSM values."""
        scopes = frozenset(values["obo_allowed_scopes"].split())
        return cls(
            region=region,
            issuer=values["issuer"],
            audience=values["audience"],
            jwks_uri=values["jwks_uri"],
            model_id=values["model_id"],
            mode_parameter_name=values["mode_parameter_name"],
            red_mode_enabled=values.get("red_mode_enabled", "false").strip().lower() == "true",
            tenant_claim=values.get("tenant_claim", "tenant_id"),
            obo_workload_name=values["obo_workload_name"],
            obo_credential_provider=values["obo_credential_provider"],
            obo_allowed_scopes=scopes,
            obo_grant_type=values.get("obo_grant_type", "TOKEN_EXCHANGE"),
            obo_resource_audiences=tuple(values.get("obo_resource_audiences", "").split()),
            card_trusted_keys=parse_trusted_keys(values["card_trusted_keys"]),
            runtime_arns={
                "triage": values["triage_runtime_arn"],
                "policy-auditor": values["policy_auditor_runtime_arn"],
                "memory-forensics": values["memory_forensics_runtime_arn"],
                "action-executor": values["action_executor_runtime_arn"],
            },
        )
