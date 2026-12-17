"""The canary is the same in both stacks and in the page, holds no credential, and the page invents nothing."""
from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import build_canary

DOC = (REPO / "docs" / "CANARY.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
SCRIPT = build_canary.SOURCE.read_text(encoding="utf-8")
TF = (REPO / "infra" / "terraform" / "modules" / "canary" / "main.tf").read_text(encoding="utf-8")
TF_VARS = (REPO / "infra" / "terraform" / "modules" / "canary" / "variables.tf").read_text(encoding="utf-8")
CDK = (REPO / "infra" / "cdk" / "lib" / "canary.ts").read_text(encoding="utf-8")
ROOT_VARS = (REPO / "infra" / "terraform" / "variables.tf").read_text(encoding="utf-8")
CONFIG = (REPO / "infra" / "cdk" / "lib" / "config.ts").read_text(encoding="utf-8")
RUNBOOK = (REPO / "docs" / "RUNBOOK.md").read_text(encoding="utf-8")


def test_both_stacks_use_the_same_runtime_and_handler_as_the_build_script_and_the_page():
    assert "syn-python-selenium-14.0" in TF and "syn-python-selenium-14.0" in CDK and "syn-python-selenium-14.0" in DOC
    assert f'"{build_canary.HANDLER}"' in TF and f'"{build_canary.HANDLER}"' in CDK


def test_the_gateway_host_rule_is_the_same_in_the_script_and_both_stacks():
    for text in (SCRIPT, TF_VARS, CDK):
        assert "gateway" in text and "bedrock-agentcore" in text and "amazonaws" in text
    assert r"\.gateway\.bedrock-agentcore\." in SCRIPT and r"\\.gateway\\.bedrock-agentcore\\." in TF_VARS and r"\.gateway\.bedrock-agentcore\." in CDK


def test_the_stacks_set_the_variables_the_script_reads_and_no_others():
    read = set(re.findall(r'os\.environ\.get\("(\w+)"', SCRIPT)) | set(re.findall(r'_number\("(\w+)"', SCRIPT))
    assert read == {"GATEWAY_URL", "LATENCY_MS", "TIMEOUT_SECONDS"}
    set_tf = set(re.findall(r"^\s+([A-Z_]+)\s+= ", TF[TF.index("environment_variables"):TF.index("artifact_config")], flags=re.MULTILINE))
    set_cdk = set(re.findall(r"\b([A-Z_]{6,}):", CDK[CDK.index("environmentVariables"):CDK.index("artifactConfig")]))
    assert set_tf == set_cdk == {"GATEWAY_URL", "LATENCY_MS"}


def _actions(text: str, pattern: str) -> dict[str, frozenset[str]]:
    return {sid: frozenset(re.findall(r'"([a-z0-9]+:[A-Za-z*]+)"', actions)) for sid, actions in re.findall(pattern, text, flags=re.DOTALL)}


def test_both_stacks_grant_the_role_the_same_actions():
    tf = _actions(TF, r'sid\s*=\s*"(\w+)"\s*actions\s*=\s*\[([^\]]*)\]')
    cdk = _actions(CDK, r'Sid: "(\w+)", Effect: "Allow", Action: \[([^\]]*)\]')
    for sid in ("WriteArtifacts", "FindTheBucket", "WriteLogs", "PublishCanaryMetrics", "UseArtifactKey"):
        assert tf[sid] == cdk[sid], sid
    assert not any("secretsmanager" in a or "bedrock-agentcore" in a for actions in tf.values() for a in actions)


def test_both_stacks_set_the_alarm_the_same_way():
    assert 'treat_missing_data  = "breaching"' in TF and 'treatMissingData: "breaching"' in CDK
    assert "evaluation_periods  = 2" in TF and "evaluationPeriods: 2" in CDK
    assert "datapoints_to_alarm = 2" in TF and "datapointsToAlarm: 2" in CDK
    assert '"LessThanThreshold"' in TF and '"LessThanThreshold"' in CDK
    assert "-canary-failure" in TF and "-canary-failure" in CDK and "-canary-failure" in RUNBOOK


def test_the_defaults_are_the_same_in_both_stacks_and_the_page():
    assert re.search(r'variable "schedule_minutes".*?default\s*=\s*5', TF_VARS, flags=re.DOTALL) and "props.scheduleMinutes ?? 5" in CDK
    assert re.search(r'variable "latency_ms".*?default\s*=\s*2000', TF_VARS, flags=re.DOTALL) and "props.latencyMs ?? 2000" in CDK
    assert re.search(r'variable "success_threshold_pct".*?default\s*=\s*90', TF_VARS, flags=re.DOTALL) and "props.successThresholdPct ?? 90" in CDK
    assert re.search(r'variable "create_canary".*?default\s*=\s*false', ROOT_VARS, flags=re.DOTALL) and "createCanary: false" in CONFIG
    for text in ("(2000)", "(90)", "(5)", "(default false)"):
        assert text in DOC, text


def test_the_script_holds_no_credential_and_sends_no_authorization_header():
    import ast

    tree = ast.parse(SCRIPT)
    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value not in (SCRIPT, ast.get_docstring(tree))]
    literal_text = " ".join(s.lower() for s in strings if len(s) < 200)
    for word in ("bearer", "authorization", "secret", "token", "api-key", "x-api-key"):
        assert word not in literal_text, word
    headers = next(k for k in ast.walk(tree) if isinstance(k, ast.keyword) and k.arg == "headers")
    assert sorted(key.value for key in headers.value.keys) == ["Accept", "Content-Type"]


def test_the_page_says_what_it_does_not_cover_and_what_is_not_verified():
    flat = " ".join(DOC.split())
    for heading in ("## What a run checks", "## What it does not cover", "## Not verified", "## The alarm and the dashboard"):
        assert re.search(rf"^{re.escape(heading)}", DOC, flags=re.MULTILINE), heading
    assert "Missing data counts as failing" in flat
    assert "silence is not a pass" in flat


@pytest.mark.parametrize("text", ["AgentCore-Canary", "agentcore-user-journey", "syn-python-selenium-1.3", "canary-test-user", "test-password", "find_element_by_id", "agentcore-canary-artifacts"])
def test_invented_names_stay_out(text):
    for source in (DOC, SCRIPT, TF, CDK):
        assert text not in source


def test_the_readme_links_to_the_page():
    assert "docs/CANARY.md" in README
