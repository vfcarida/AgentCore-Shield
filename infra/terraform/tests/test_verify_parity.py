"""Tests for infra/terraform/verify_parity.py, on the real repository and on small synthetic trees."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
import textwrap
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]

_spec = importlib.util.spec_from_file_location("verify_parity", HERE.parent / "verify_parity.py")
vp = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
sys.modules["verify_parity"] = vp  # dataclasses resolves annotations through sys.modules
_spec.loader.exec_module(vp)


CATALOG = """
version: v1
parameters:
  gateway_arn: {description: Gateway ARN.}
artifacts:
  - id: refund-abac
    file: cedar/01.cedar
    kind: policy
    api_target: definition.cedar
    validation_mode: FAIL_ON_ANY_FINDINGS
    params: [gateway_arn]
    owasp: [ASI02]
  - id: mcp-io-guardrails
    file: guardrails/02.cedar
    kind: policy
    api_target: definition.policy
    validation_mode: FAIL_ON_ANY_FINDINGS
    params: [gateway_arn]
    owasp: [ASI01]
"""

ROOT_TF = {
    "versions.tf": """
        terraform {
          required_providers {
            aws = {
              source  = "hashicorp/aws"
              version = ">= 6.68.0"
            }
            awscc = {
              source = "hashicorp/awscc"
            }
          }
        }
    """,
    "main.tf": """
        module "gateway_policy" {
          source = "./modules/gateway-policy"
        }
        module "runtime_v2" {
          source = "./modules/runtime-v2"
        }
    """,
}

GATEWAY_TF = """
    module "controls" {
      source       = "../control-renderer"
      artifact_ids = ["refund-abac", "mcp-io-guardrails"]
      params = {
        gateway_arn = aws_bedrockagentcore_gateway.mcp.gateway_arn
      }
    }
    resource "aws_bedrockagentcore_policy" "cedar" {
      definition {
        cedar {
          statement = "x"
        }
      }
    }
    resource "awscc_bedrockagentcore_policy" "policy" {
      definition = { policy = { statement = "x" } }
    }
"""

RUNTIME_TF = """
    variable "max_lifetime_seconds" {
      default = 28800
    }
    resource "aws_bedrockagentcore_agent_runtime" "this" {
      platform_version = "V2"
      lifecycle_configuration = [{ max_lifetime = var.max_lifetime_seconds }]
    }
"""


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text), encoding="utf-8")


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    _write(tmp_path / "control-library" / "catalog.yaml", CATALOG)
    tf = tmp_path / "infra" / "terraform"
    for name, text in ROOT_TF.items():
        _write(tf / name, text)
    _write(tf / "modules" / "gateway-policy" / "main.tf", GATEWAY_TF)
    _write(tf / "modules" / "runtime-v2" / "main.tf", RUNTIME_TF)
    shutil.copy(REPO / "scripts" / "registry_governance.py", _mk(tmp_path / "scripts") / "registry_governance.py")
    shutil.copy(
        REPO / "infra" / "terraform" / "modules" / "registry-obs" / "personas.json",
        _mk(tf / "modules" / "registry-obs") / "personas.json",
    )
    (tmp_path / "infra" / "cdk").mkdir(parents=True)
    return tmp_path


def _mk(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    return path


def _issues(repo: Path, stack: str = "terraform") -> list[str]:
    return vp.run(repo, stack).issues


# ---------------------------------------------------------------------------- real repository


def test_real_terraform_stack_maps_every_catalog_entry() -> None:
    report = vp.run(REPO, "terraform")
    assert report.issues == []
    catalog = vp.load_catalog(REPO)
    ok = {r["artifact"] for r in report.rows if r.get("artifact") and r["status"] == "ok"}
    assert ok == {a["id"] for a in catalog["artifacts"]}


@pytest.mark.skipif(
    bool(vp._files(REPO / "infra" / "cdk", (".ts",))), reason="the CDK stack exists; parity is checked by the synthetic tests"
)
def test_real_repository_reports_the_empty_cdk_stack() -> None:
    assert vp.main(["--stack", "both"]) == 1
    issues = vp.run(REPO, "both").issues
    assert issues == ["cdk: infra/cdk has no TypeScript sources; nothing in the catalog is mapped"]


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert vp.main(["--stack", "terraform", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["issues"] == [] and len(data["rows"]) == 17  # 10 catalog artifacts and 7 parameters


# ---------------------------------------------------------------------------- synthetic trees


def test_synthetic_repository_passes(repo: Path) -> None:
    assert _issues(repo) == []


def test_unmapped_artifact_is_reported(repo: Path) -> None:
    path = repo / "infra" / "terraform" / "modules" / "gateway-policy" / "main.tf"
    path.write_text(path.read_text().replace(', "mcp-io-guardrails"', ""), encoding="utf-8")
    assert "terraform: artifact mcp-io-guardrails is not rendered by any module" in _issues(repo)


def test_definition_policy_without_awscc_is_reported(repo: Path) -> None:
    path = repo / "infra" / "terraform" / "modules" / "gateway-policy" / "main.tf"
    text = path.read_text().split('resource "awscc_bedrockagentcore_policy"')[0]
    path.write_text(text, encoding="utf-8")
    assert any("awscc_bedrockagentcore_policy" in i and "mcp-io-guardrails" in i for i in _issues(repo))


def test_definition_policy_on_the_aws_resource_is_reported(repo: Path) -> None:
    path = repo / "infra" / "terraform" / "modules" / "gateway-policy" / "main.tf"
    path.write_text(path.read_text().replace("cedar {\n      statement", "policy {\n      statement"), encoding="utf-8")
    assert any("definition.policy must use awscc_bedrockagentcore_policy" in i for i in _issues(repo))


def test_module_not_used_by_root_is_reported(repo: Path) -> None:
    main = repo / "infra" / "terraform" / "main.tf"
    main.write_text(main.read_text().replace('"./modules/gateway-policy"', '"./modules/other"'), encoding="utf-8")
    assert any("root module never uses it" in i for i in _issues(repo))


def test_missing_parameter_is_reported(repo: Path) -> None:
    path = repo / "infra" / "terraform" / "modules" / "gateway-policy" / "main.tf"
    path.write_text(path.read_text().replace("gateway_arn = aws", "other = aws"), encoding="utf-8")
    assert "terraform: catalog parameter gateway_arn is never passed to the renderer" in _issues(repo)


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ('platform_version = "V2"', 'platform_version = "V1"', 'platform_version = "V2"'),
        ("lifecycle_configuration = [{ max_lifetime = var.max_lifetime_seconds }]", "", "max_lifetime"),
        ("default = 28800", "default = 3600", "max_lifetime_seconds must default to 28800"),
    ],
)
def test_runtime_invariants(repo: Path, old: str, new: str, expected: str) -> None:
    path = repo / "infra" / "terraform" / "modules" / "runtime-v2" / "main.tf"
    path.write_text(path.read_text().replace(old, new), encoding="utf-8")
    assert any(expected in i for i in _issues(repo))


def test_plain_client_secret_is_reported(repo: Path) -> None:
    _write(repo / "infra" / "terraform" / "modules" / "runtime-v2" / "oauth.tf", 'resource "x" "y" {\n  client_secret = var.s\n}\n')
    assert any("client_secret_wo" in i for i in _issues(repo))


def test_latest_image_is_reported(repo: Path) -> None:
    _write(repo / "infra" / "terraform" / "terraform.tfvars.example", 'image = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/agent:latest"\n')
    assert any(":latest image" in i for i in _issues(repo))


def test_old_provider_version_is_reported(repo: Path) -> None:
    path = repo / "infra" / "terraform" / "versions.tf"
    path.write_text(path.read_text().replace(">= 6.68.0", ">= 6.0.0"), encoding="utf-8")
    assert any(">= 6.68.0" in i for i in _issues(repo))


def test_persona_drift_is_reported(repo: Path) -> None:
    path = repo / "infra" / "terraform" / "modules" / "registry-obs" / "personas.json"
    data = json.loads(path.read_text())
    data["personas"]["Publisher"]["allow"].append("agent-registry:UpdateRegistryRecordStatus")
    path.write_text(json.dumps(data), encoding="utf-8")
    assert "terraform: persona Publisher actions differ from scripts/registry_governance.py" in _issues(repo)


def test_cdk_mapping(repo: Path) -> None:
    _write(
        repo / "infra" / "cdk" / "lib" / "policies.ts",
        """
        import { CfnPolicy } from "aws-cdk-lib/aws-bedrockagentcore";
        const ids = ["refund-abac", "mcp-io-guardrails"];
        render({ gateway_arn: gateway.attrGatewayArn });
        new CfnPolicy(this, "p", {});
        """,
    )
    assert _issues(repo, "cdk") == []
    _write(repo / "infra" / "cdk" / "lib" / "runtime.ts", "new Runtime(this, 'r', { manageDeliveryResourcePolicy: true });\n")
    assert any("manageDeliveryResourcePolicy must be false" in i for i in _issues(repo, "cdk"))


def test_cdk_ignores_node_modules(repo: Path) -> None:
    _write(repo / "infra" / "cdk" / "node_modules" / "x" / "index.ts", 'const a = "refund-abac"; CfnPolicy;\n')
    assert _issues(repo, "cdk") == ["cdk: infra/cdk has no TypeScript sources; nothing in the catalog is mapped"]
