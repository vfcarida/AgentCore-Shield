"""The Cognito pool requires MFA by default in both stacks, and the compliance page says what is true."""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TF_POOL = (REPO / "infra" / "terraform" / "modules" / "security-foundation" / "cognito.tf").read_text(encoding="utf-8")
TF_VARS = (REPO / "infra" / "terraform" / "modules" / "security-foundation" / "variables.tf").read_text(encoding="utf-8")
TF_ROOT = (REPO / "infra" / "terraform" / "variables.tf").read_text(encoding="utf-8")
CDK_POOL = (REPO / "infra" / "cdk" / "lib" / "security-foundation.ts").read_text(encoding="utf-8")
CDK_CONFIG = (REPO / "infra" / "cdk" / "lib" / "config.ts").read_text(encoding="utf-8")
SOC2 = (REPO / "docs" / "compliance" / "SOC2_CONTROLS.md").read_text(encoding="utf-8")


def test_both_stacks_default_to_on_and_read_the_setting():
    assert "mfa_configuration        = var.mfa_configuration" in TF_POOL
    assert re.search(r'variable "mfa_configuration".*?default\s*=\s*"ON"', TF_VARS, flags=re.DOTALL)
    assert re.search(r'variable "cognito_mfa_configuration".*?default\s*=\s*"ON"', TF_ROOT, flags=re.DOTALL)
    assert 'mfaConfiguration: props.mfaConfiguration ?? "ON"' in CDK_POOL
    assert 'cognitoMfaConfiguration: "ON"' in CDK_CONFIG


def test_neither_stack_has_a_way_to_turn_mfa_off():
    assert '["ON", "OPTIONAL"]' in TF_VARS and '["ON", "OPTIONAL"]' in TF_ROOT and '["ON", "OPTIONAL"].includes' in CDK_POOL
    assert '"OFF"' not in TF_POOL


def test_the_soc2_page_does_not_say_the_pool_is_optional_and_says_it_is_pool_wide():
    flat = " ".join(SOC2.split())
    assert "MFA in the Cognito pool is optional" not in flat
    assert "not per group" in flat
