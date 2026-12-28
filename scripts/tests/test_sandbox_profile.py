"""The sandbox profile is the same in the Terraform example, the Terraform test and the CDK example."""

import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TFVARS = REPO / "infra" / "terraform" / "sandbox.tfvars.example"
TFTEST = REPO / "infra" / "terraform" / "tests" / "root.tftest.hcl"
CDK = REPO / "infra" / "cdk" / "sandbox.context.example.json"
TEARDOWN = REPO / "docs" / "TEARDOWN.md"

# Terraform variable -> CDK setting for every value of the profile.
TF_TO_CDK = {
    "deletion_protection": "deletionProtection",
    "kms_deletion_window_days": "kmsDeletionWindowDays",
    "log_retention_days": "logRetentionDays",
    "create_slo": "createSlo",
    "create_audit_trail": "createAuditTrail",
    "create_canary": "createCanary",
    "create_registry_publisher": "createRegistryPublisher",
    "create_gdpr_erasure": "createGdprErasure",
    "enable_org_scps": None,  # CDK creates the SCP only when approvedMcpServicePrincipal is set
}


def _profile(text: str) -> dict[str, object]:
    block = text.split("# --- sandbox profile: begin ---", 1)[1].split("# --- sandbox profile: end ---", 1)[0]
    values: dict[str, object] = {}
    for line in block.splitlines():
        line = line.strip()
        if not line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        values[key] = json.loads(value)
    return values


def test_the_terraform_example_and_the_terraform_test_use_the_same_profile():
    assert _profile(TFVARS.read_text(encoding="utf-8")) == _profile(TFTEST.read_text(encoding="utf-8"))


def test_the_profile_turns_protection_off_and_the_locking_features_off():
    profile = _profile(TFVARS.read_text(encoding="utf-8"))
    assert profile["deletion_protection"] is False and profile["kms_deletion_window_days"] == 7
    assert not any(profile[k] for k in ("create_audit_trail", "create_canary", "create_slo", "create_registry_publisher", "create_gdpr_erasure"))


def test_the_cdk_example_has_the_same_profile():
    profile = _profile(TFVARS.read_text(encoding="utf-8"))
    cdk = json.loads(CDK.read_text(encoding="utf-8"))
    assert set(profile) == set(TF_TO_CDK)
    for tf_key, cdk_key in TF_TO_CDK.items():
        if cdk_key is None:
            assert not cdk.get("approvedMcpServicePrincipal")
        else:
            assert cdk[cdk_key] == profile[tf_key], tf_key


def test_the_examples_hold_no_secret_and_no_latest_tag():
    for path in (TFVARS, CDK):
        text = path.read_text(encoding="utf-8")
        assert ":latest" not in text
        assert not re.search(r"(secret|password|token)\s*[=:]\s*\"[^\"]+\"", text, re.IGNORECASE), path


def test_the_teardown_guide_names_both_profiles():
    text = TEARDOWN.read_text(encoding="utf-8")
    assert "sandbox.tfvars.example" in text and "sandbox.context.example.json" in text
