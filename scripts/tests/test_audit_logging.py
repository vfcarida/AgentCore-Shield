"""docs/AUDIT_LOGGING.md and the two stacks agree, the retention reaches every function module, and nothing is invented."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DOC = (REPO / "docs" / "AUDIT_LOGGING.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
TF_MAIN = (REPO / "infra" / "terraform" / "modules" / "audit-trail" / "main.tf").read_text(encoding="utf-8")
TF_VARS = (REPO / "infra" / "terraform" / "modules" / "audit-trail" / "variables.tf").read_text(encoding="utf-8")
CDK = (REPO / "infra" / "cdk" / "lib" / "audit-trail.ts").read_text(encoding="utf-8")
ROOT_TF = (REPO / "infra" / "terraform" / "main.tf").read_text(encoding="utf-8")
STACK = (REPO / "infra" / "cdk" / "lib" / "shield-stack.ts").read_text(encoding="utf-8")
ADR = (REPO / "docs" / "adr" / "0001-wildcard-resources.md").read_text(encoding="utf-8")


def _resource_types(text: str) -> set[str]:
    return set(re.findall(r'"(AWS::[A-Za-z0-9]+::[A-Za-z0-9]+)"', text))


def test_both_stacks_record_the_same_data_events_by_default():
    tf = _resource_types(TF_VARS)
    assert tf == _resource_types(CDK) == _resource_types(ROOT_TF)
    assert {"AWS::BedrockAgentCore::Gateway", "AWS::BedrockAgentCore::Memory", "AWS::BedrockAgentCore::Runtime"} <= tf


def test_every_bucket_and_key_setting_is_in_both_stacks():
    for needle in ("BucketOwnerEnforced", "DenyInsecureTransport", "DenyBypassOfRetention", "CloudTrailWritesTheLogs", "CloudTrailChecksTheBucket", "AccountRootAdministers", "CloudTrailEncrypts", "bucket-owner-full-control", "kms:GenerateDataKey*"):
        assert needle in TF_MAIN and needle in CDK, needle
    assert "GOVERNANCE" in TF_VARS and "GOVERNANCE" in CDK


def test_the_default_retention_is_90_days_in_both_stacks_and_the_page():
    assert re.search(r'variable "retention_days".*?default\s*=\s*90', TF_VARS, flags=re.DOTALL)
    assert "props.retentionDays ?? 90" in CDK
    assert "(90 days)" in DOC and "audit_retention_days" in DOC and "(`GOVERNANCE`)" in DOC


def test_the_retention_reaches_every_module_that_creates_a_function():
    for module in ("lambdas", "hitl", "mcp_tools", "registry_publisher", "gdpr_erasure"):
        block = re.search(rf'module "{module}" \{{.*?\n\}}\n', ROOT_TF, flags=re.DOTALL)
        assert block and re.search(r"log_retention_days\s*=\s*var\.log_retention_days", block.group(0)), module
    # CDK: the shared settings go to every construct that spreads them, and the interceptors get them explicitly.
    assert STACK.count("logRetentionDays: config.logRetentionDays") >= 2


def test_the_audit_trail_is_off_by_default_in_both_stacks():
    assert re.search(r'variable "create_audit_trail".*?default\s*=\s*false', (REPO / "infra" / "terraform" / "variables.tf").read_text(encoding="utf-8"), flags=re.DOTALL)
    assert "createAuditTrail: false" in (REPO / "infra" / "cdk" / "lib" / "config.ts").read_text(encoding="utf-8")


def test_the_new_wildcards_are_in_the_adr():
    assert ADR.count("modules/audit-trail/main.tf") >= 2


def test_the_page_does_not_call_governance_immutable_and_names_the_limits():
    flat = " ".join(DOC.split())
    assert "a guard rail, not immutability" in flat
    assert "CloudWatch Logs has no immutability" in flat
    for heading in ("## What is immutable and what is not", "## Personal data and erasure", "## Not built, and why", "## Not verified"):
        assert re.search(rf"^{re.escape(heading)}", DOC, flags=re.MULTILINE), heading


@pytest.mark.parametrize("text", ["agentcore-audit-logs", "audit-log-aggregator", "AWS::Bedrock::Agent\"", "AWS::Bedrock::Agent'", "CC6.8", "agentcore-bedrock-audit", "AES256"])
def test_invented_names_stay_out(text):
    assert text not in DOC and text not in TF_MAIN and text not in CDK


def test_the_readme_links_to_the_page():
    assert "docs/AUDIT_LOGGING.md" in README
