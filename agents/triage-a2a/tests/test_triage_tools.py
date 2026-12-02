import asyncio
import json

import pytest

from strands_agentcore_shield.errors import GatewayError
from strands_agentcore_shield.specialist_runtime import ToolContext
from strands_agentcore_shield.testing import TEST_REGION, gateway_reply, mock_gateway, request_scope
from triage_a2a.definition import DEFINITION, RUNBOOK_SEARCH_TOOL


def setup(handler):
    gateway = mock_gateway(handler, DEFINITION.gateway_tools)
    tools = {t.tool_name: t for t in DEFINITION.build_tools(ToolContext(gateway, {}, TEST_REGION, lambda s: object()))}
    return tools


def test_only_a_read_only_runbook_search_is_reachable():
    assert DEFINITION.gateway_tools == {RUNBOOK_SEARCH_TOOL}
    assert not any(word in RUNBOOK_SEARCH_TOOL for word in ("finance", "refund", "disburse", "write", "approve"))


def test_search_uses_the_gateway_with_the_callers_token_and_clamps_top_k():
    seen = []

    def handler(request):
        seen.append(request)
        return gateway_reply("runbook-17: restart the queue")

    tools = setup(handler)

    async def go():
        with request_scope("obo-1"):
            return await tools["search_runbooks"]("queue stuck " * 500, top_k=99)

    assert asyncio.run(go()) == "runbook-17: restart the queue"
    body = json.loads(seen[0].content)
    assert seen[0].headers["authorization"] == "Bearer obo-1"
    assert body["params"]["name"] == RUNBOOK_SEARCH_TOOL
    assert body["params"]["arguments"]["topK"] == 5 and len(body["params"]["arguments"]["query"]) == 2000


def test_search_without_an_obo_token_makes_no_request():
    calls = []
    tools = setup(lambda r: calls.append(r) or gateway_reply("x"))

    async def go():
        with request_scope(None):
            await tools["search_runbooks"]("q")

    with pytest.raises(GatewayError):
        asyncio.run(go())
    assert calls == []


def test_the_agent_has_no_financial_tool():
    tools = setup(lambda r: gateway_reply("x"))
    assert set(tools) == {"search_runbooks"}
