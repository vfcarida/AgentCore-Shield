import asyncio
import json
from pathlib import Path

import pytest

from memory_forensics_a2a import definition
from memory_forensics_a2a.definition import DEFINITION, QUARANTINE_TOOL, QUERY_TOOL, WRITE_TOOL
from strands_agentcore_shield.errors import GatewayError
from strands_agentcore_shield.specialist_runtime import ToolContext
from strands_agentcore_shield.testing import TEST_REGION, gateway_reply, mock_gateway, request_scope


def setup(handler):
    gateway = mock_gateway(handler, DEFINITION.gateway_tools)
    return {t.tool_name: t for t in DEFINITION.build_tools(ToolContext(gateway, {}, TEST_REGION, lambda s: object()))}


def test_every_memory_operation_is_a_gateway_call():
    seen = []
    tools = setup(lambda r: seen.append(json.loads(r.content)) or gateway_reply("[]"))

    async def go():
        with request_scope("obo"):
            await tools["query_events"]("actor-1", "refund history", limit=500)
            await tools["write_event"]("actor-1", "note: no drift found")
            await tools["list_quarantined"](limit=0)

    asyncio.run(go())
    assert [c["params"]["name"] for c in seen] == [QUERY_TOOL, WRITE_TOOL, QUARANTINE_TOOL]
    assert seen[0]["params"]["arguments"]["limit"] == 50 and seen[2]["params"]["arguments"]["limit"] == 1


def test_package_never_touches_the_memory_data_plane_directly():
    source = "\n".join(p.read_text(encoding="utf-8") for p in Path(definition.__file__).parent.glob("*.py"))
    for forbidden in ("boto3", "bedrock-agentcore", "bedrock_agentcore", "create_event", "CreateEvent", "retrieve_memory_records"):
        assert forbidden not in source.replace("Never touches", ""), forbidden
    assert DEFINITION.gateway_tools == {QUERY_TOOL, WRITE_TOOL, QUARANTINE_TOOL}


@pytest.mark.parametrize("actor", ["../other-tenant", "a/b", "", " a", "a" * 200, "a;drop"])
def test_actor_ids_cannot_traverse(actor):
    calls = []
    tools = setup(lambda r: calls.append(r) or gateway_reply("[]"))

    async def go():
        with request_scope():
            await tools["query_events"](actor, "q")

    with pytest.raises(ValueError):
        asyncio.run(go())
    assert calls == []


def test_no_token_no_call():
    calls = []
    tools = setup(lambda r: calls.append(r) or gateway_reply("[]"))

    async def go():
        with request_scope(None):
            await tools["list_quarantined"]()

    with pytest.raises(GatewayError):
        asyncio.run(go())
    assert calls == []
