import json

import boto3
import pytest
from ag_ui_strands import StrandsAgent
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from strands_agentcore_shield.a2ui_strands_adapter import ShieldA2UIStrandsAgent
from strands_agentcore_shield.errors import SecurityConfigurationError
from supervisor_agui.agent_factory import build_bedrock_model
from supervisor_agui.config import (
    OPTIONAL_KEYS,
    REQUIRED_KEYS,
    SupervisorConfig,
    parse_trusted_keys,
)
from supervisor_agui.main import build_deps


def pem(key=None) -> str:
    key = key or ec.generate_private_key(ec.SECP256R1())
    return key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def values(**over):
    base = {
        "issuer": "https://idp.example.com/",
        "audience": "shield-api",
        "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
        "model_id": "test-model",
        "mode_parameter_name": "/shield/dev/mode",
        "obo_workload_name": "shield-supervisor",
        "obo_credential_provider": "idp-obo",
        "obo_allowed_scopes": "triage:read policy-audit:review memory-forensics:read finance:refund finance:disburse",
        "card_trusted_keys": json.dumps({"card-key-1": pem()}),
        "triage_runtime_arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/triage-1",
        "policy_auditor_runtime_arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/policy-1",
        "memory_forensics_runtime_arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/memory-1",
        "action_executor_runtime_arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/action-1",
    }
    base.update(over)
    return base


def test_required_keys_cover_every_non_optional_setting():
    assert set(values()) == set(REQUIRED_KEYS)
    assert "red_mode_enabled" in OPTIONAL_KEYS


def test_config_defaults_keep_red_mode_off():
    cfg = SupervisorConfig.from_ssm(values(), "us-east-1")
    assert cfg.red_mode_enabled is False and cfg.tenant_claim == "tenant_id" and cfg.obo_grant_type == "TOKEN_EXCHANGE"
    assert SupervisorConfig.from_ssm(values(red_mode_enabled="TRUE"), "us-east-1").red_mode_enabled is True
    assert SupervisorConfig.from_ssm(values(red_mode_enabled="yes"), "us-east-1").red_mode_enabled is False


@pytest.mark.parametrize(
    "raw",
    ["not json", "{}", json.dumps({"k": "not a pem"}), json.dumps({"k": pem(rsa.generate_private_key(65537, 2048))}), json.dumps([1])],
)
def test_trusted_keys_must_be_p256_public_keys(raw):
    with pytest.raises(SecurityConfigurationError):
        parse_trusted_keys(raw)


@pytest.mark.parametrize("over", [{"issuer": "http://idp.example.com/"}, {"audience": " "}, {"jwks_uri": "http://x/jwks"}])
def test_insecure_identity_settings_stop_startup(over):
    cfg = SupervisorConfig.from_ssm(values(**over), "us-east-1")
    with pytest.raises(SecurityConfigurationError):
        build_deps(cfg, ssm_client=object())


def test_build_deps_wires_blue_and_red_agents_without_network(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    cfg = SupervisorConfig.from_ssm(values(red_mode_enabled="true"), "us-east-1")

    class Ssm:
        def get_parameter(self, Name):
            assert Name == "/shield/dev/mode"
            return {"Parameter": {"Value": "red"}}

    deps = build_deps(cfg, Ssm())
    assert isinstance(deps.blue_agent, ShieldA2UIStrandsAgent)
    assert isinstance(deps.red_agent, StrandsAgent)
    assert deps.modes.current().value == "red"
    assert len(deps.on_shutdown) == 1


def test_model_enables_prompt_caching(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    model = build_bedrock_model("test-model", "us-east-1")
    cache = model.get_config()["cache_config"]
    assert cache.strategy == "auto"


def test_obo_client_is_a_bedrock_agentcore_data_plane_client():
    client = boto3.client("bedrock-agentcore", region_name="us-east-1")
    assert hasattr(client, "get_workload_access_token_for_jwt") and hasattr(client, "get_resource_oauth2_token")
