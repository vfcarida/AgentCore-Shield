"""The functions on the SLO dashboard are the functions the stacks can create: no function is missing from it."""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import build_lambdas

TF_MAIN = (REPO / "infra" / "terraform" / "main.tf").read_text(encoding="utf-8").replace("\r\n", "\n")
STACK = (REPO / "infra" / "cdk" / "lib" / "shield-stack.ts").read_text(encoding="utf-8").replace("\r\n", "\n")


def _tf_names() -> set[str]:
    block = TF_MAIN.split("function_names = concat(")[1].split("\n  )")[0]
    return set(re.findall(r'"\$\{var\.name_prefix\}-([a-z-]+)"', block))


def _cdk_names() -> set[str]:
    block = STACK.split("functionNames: [")[1].split("\n        ],")[0]
    return set(re.findall(r"`\$\{prefix\}-([a-z-]+)`", block))


def test_every_function_the_build_makes_is_on_the_dashboard_in_both_stacks():
    expected = set(build_lambdas.LAMBDAS)
    assert _tf_names() == expected
    assert _cdk_names() == expected


def test_each_name_is_listed_only_when_its_function_is_created():
    for flag_tf, flag_cdk, name in (
        ("create_lambdas", "createLambdas", "request-pipeline"),
        ("create_mcp_tools", "createMcpTools", "mcp-tools"),
        ("create_hitl", "createHitl", "hitl-callback"),
        ("create_registry_publisher", "createRegistryPublisher", "registry-publisher"),
        ("create_gdpr_erasure", "createGdprErasure", "gdpr-erasure"),
    ):
        tf_line = next(line for line in TF_MAIN.splitlines() if f"-{name}" in line and "var.create_" in line)
        cdk_line = next(line for line in STACK.splitlines() if f"-{name}" in line and "config.create" in line)
        assert f"var.{flag_tf} ?" in tf_line, name
        assert f"config.{flag_cdk} ?" in cdk_line, name
