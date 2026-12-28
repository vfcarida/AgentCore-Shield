"""The policy-mode guard: one list of actions in the SCP, the Terraform rule and the CDK rule, and what the SCP decides.

AWS evaluates an SCP; this repository cannot. The evaluator below covers only what this one statement uses
(Deny, an action list, ArnNotLike on aws:PrincipalArn), so the test shows the intent of the file, not AWS behavior.
"""

import fnmatch
import json
import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCP = REPO / "control-library" / "iam-scp" / "policy-mode-guard-scp.json"
TF = REPO / "infra" / "terraform" / "modules" / "security-foundation" / "alerts.tf"
CDK = REPO / "infra" / "cdk" / "lib" / "security-foundation.ts"
ADMIN = "arn:aws:iam::*:role/shield-deployer"


def _statement():
    return json.loads(SCP.read_text(encoding="utf-8").replace("<<policy_admin_principal_arn>>", ADMIN))["Statement"][0]


def _denied(action: str, principal_arn: str) -> bool:
    s = _statement()
    matches_action = action in s["Action"]
    exempt = fnmatch.fnmatchcase(principal_arn, s["Condition"]["ArnNotLike"]["aws:PrincipalArn"])
    return s["Effect"] == "Deny" and matches_action and not exempt


def _scp_events():
    return sorted(a.split(":", 1)[1] for a in _statement()["Action"])


def test_the_terraform_and_cdk_rules_alert_on_exactly_the_actions_the_scp_denies():
    tf = re.search(r"policy_change_events\s*=\s*\[([^\]]*)\]", TF.read_text(encoding="utf-8")).group(1)
    cdk = re.search(r"POLICY_CHANGE_EVENTS\s*=\s*\[([^\]]*)\]", CDK.read_text(encoding="utf-8")).group(1)
    assert sorted(re.findall(r'"([A-Za-z]+)"', tf)) == _scp_events() == sorted(re.findall(r'"([A-Za-z]+)"', cdk))


def test_the_call_that_switches_enforce_to_log_only_is_covered():
    assert {"UpdateGateway", "UpdatePolicyEngine", "DeletePolicyEngine", "CreatePolicy", "UpdatePolicy", "DeletePolicy"} <= set(_scp_events())


@pytest.mark.parametrize("principal", [
    "arn:aws:iam::111122223333:role/developer",
    "arn:aws:sts::111122223333:assumed-role/developer/session",
    "arn:aws:iam::111122223333:role/shield-deployer-not",
    "arn:aws:iam::111122223333:user/shield-deployer",
])
def test_anyone_but_the_admin_role_is_denied(principal):
    assert _denied("bedrock-agentcore:UpdateGateway", principal)


def test_the_admin_role_in_any_account_is_not_denied():
    assert not _denied("bedrock-agentcore:UpdateGateway", "arn:aws:iam::111122223333:role/shield-deployer")
    assert not _denied("bedrock-agentcore:UpdateGateway", "arn:aws:iam::444455556666:role/shield-deployer")


def test_reading_and_calling_tools_are_not_affected():
    for action in ("bedrock-agentcore:GetGateway", "bedrock-agentcore:InvokeGateway", "bedrock-agentcore:ListPolicies"):
        assert not _denied(action, "arn:aws:iam::111122223333:role/developer")


def test_the_runbook_has_the_response():
    text = (REPO / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")
    assert "## Policy-mode change" in text and "policy_admin_principal_arn" in text
