"""docs/MIGRATION_GUIDE.md: structure, no invented facts, and the code blocks it marks as offline really run."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
GUIDE = (REPO / "docs" / "MIGRATION_GUIDE.md").read_text(encoding="utf-8")
README = (REPO / "README.md").read_text(encoding="utf-8")
MARK = "# runs offline in the test suite"


def _blocks() -> list[str]:
    found = re.findall(r"```python\n(.*?)```", GUIDE, flags=re.DOTALL)
    return [b for b in found if b.startswith(MARK)]


def _section(title: str) -> str:
    match = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", GUIDE, flags=re.DOTALL | re.MULTILINE)
    assert match, title
    return match.group(1)


def test_the_guide_is_long_enough_and_linked_from_the_readme():
    assert len(GUIDE.split()) > 2000
    assert "docs/MIGRATION_GUIDE.md" in README


def test_the_process_has_eight_steps_in_order():
    numbers = [int(n) for n in re.findall(r"^## Step (\d+):", GUIDE, flags=re.MULTILINE)]
    assert numbers == list(range(1, 9))


def test_troubleshooting_lists_at_least_five_issues():
    assert len(re.findall(r"^### ", _section("Troubleshooting"), flags=re.MULTILINE)) >= 5


def test_it_says_what_is_not_verified():
    assert re.search(r"^## What is not verified", GUIDE, flags=re.MULTILINE)


@pytest.mark.parametrize("text", ["support@agentcore-shield.dev", "export-knowledge-base", "create_slo_dashboard", "$2.10", "-27%"])
def test_invented_facts_stay_out(text):
    assert text not in GUIDE


def test_there_are_four_offline_blocks():
    assert len(_blocks()) == 4


def _run(index: int) -> dict:
    scope: dict = {"__name__": f"guide_block_{index}"}
    exec(compile(_blocks()[index], f"MIGRATION_GUIDE.md[{index}]", "exec"), scope)  # noqa: S102
    return scope


def test_classic_handler_answers_in_the_function_schema_shape():
    handler = _run(0)["lambda_handler"]
    event = {"function": "get_balance", "actionGroup": "x", "parameters": [{"name": "accountId", "value": "acc-1"}]}
    out = handler(event, None)
    assert out["response"]["function"] == "get_balance"
    assert json.loads(out["response"]["functionResponse"]["responseBody"]["TEXT"]["body"])["accountId"] == "acc-1"


def test_gateway_handler_reads_tool_name_from_context_and_requires_tenant():
    handler = _run(1)["lambda_handler"]
    ctx = SimpleNamespace(client_context=SimpleNamespace(custom={"bedrockAgentCoreToolName": "bank-tools___get_balance"}))
    ok = handler({"accountId": "acc-1", "tenantId": "t1"}, ctx)
    assert ok["statusCode"] == 200
    assert handler({"accountId": "acc-1"}, ctx)["statusCode"] == 403
    assert handler({"accountId": "bad id!", "tenantId": "t1"}, ctx)["statusCode"] == 400
    other = SimpleNamespace(client_context=SimpleNamespace(custom={"bedrockAgentCoreToolName": "x___y"}))
    assert handler({"accountId": "a", "tenantId": "t1"}, other)["statusCode"] == 404


def test_session_block_runs():
    sdk = REPO / "sdk" / "strands-agentcore-shield"
    candidates = [p for p in (sdk, sdk / "src") if p.exists()]
    for p in candidates:
        sys.path.insert(0, str(p))
    try:
        pytest.importorskip("strands_agentcore_shield")
        _run(2)
    finally:
        for p in candidates:
            sys.path.remove(str(p))


def test_gateway_client_block_runs():
    sdk = REPO / "sdk" / "strands-agentcore-shield"
    candidates = [p for p in (sdk, sdk / "src") if p.exists()]
    for p in candidates:
        sys.path.insert(0, str(p))
    try:
        pytest.importorskip("strands_agentcore_shield")
        _run(3)
    finally:
        for p in candidates:
            sys.path.remove(str(p))
