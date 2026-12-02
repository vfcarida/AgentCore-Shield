import asyncio
import json
import math

import pytest

from action_executor_a2a.definition import (
    CHECK_APPROVAL_TOOL,
    DEFINITION,
    DISBURSE_TOOL,
    REFUND_TOOL,
    REQUEST_APPROVAL_TOOL,
)
from strands_agentcore_shield.errors import ShieldError
from strands_agentcore_shield.specialist_runtime import ToolContext
from strands_agentcore_shield.testing import TEST_REGION, gateway_reply, mock_gateway, request_scope


class Backend:
    """A fake Gateway that records calls and answers per tool."""

    def __init__(self, approval_reply=None):
        self.calls = []
        self.approval_reply = approval_reply or {"status": "APPROVED", "approvalToken": "hitl-token-xyz"}

    def __call__(self, request):
        body = json.loads(request.content)["params"]
        self.calls.append(body)
        if body["name"] == CHECK_APPROVAL_TOOL:
            return gateway_reply(json.dumps(self.approval_reply))
        if body["name"] == REQUEST_APPROVAL_TOOL:
            return gateway_reply(json.dumps({"approvalRequestId": "appr-1", "status": "PENDING"}))
        return gateway_reply("done")


def setup(backend):
    gateway = mock_gateway(backend, DEFINITION.gateway_tools)
    return {t.tool_name: t for t in DEFINITION.build_tools(ToolContext(gateway, {}, TEST_REGION, lambda s: object()))}


def test_gateway_tool_list_is_exactly_the_finance_and_approval_tools():
    assert DEFINITION.gateway_tools == {REFUND_TOOL, DISBURSE_TOOL, REQUEST_APPROVAL_TOOL, CHECK_APPROVAL_TOOL}
    assert REFUND_TOOL == "finance-tools___process_refund" and DISBURSE_TOOL == "finance-tools___disburse_payment"


def test_small_refund_goes_through_without_an_approval_token():
    backend = Backend()
    tools = setup(backend)

    async def go():
        with request_scope():
            return await tools["process_refund"]("order-1", 249.99)

    assert asyncio.run(go()) == "done"
    assert backend.calls[0] == {"name": REFUND_TOOL, "arguments": {"orderId": "order-1", "amountUsd": 249.99}}


def test_large_refund_without_approval_is_refused_before_the_gateway():
    backend = Backend()
    tools = setup(backend)

    async def go(**kw):
        with request_scope():
            await tools["process_refund"]("order-1", 250, **kw)

    with pytest.raises(ShieldError, match="approval"):
        asyncio.run(go())
    with pytest.raises(ShieldError, match="approval"):
        asyncio.run(go(approval_request_id="made-up-by-the-model"))
    assert backend.calls == []


def test_approved_request_unlocks_the_refund_and_the_model_never_sees_the_token():
    backend = Backend()
    tools = setup(backend)

    async def go():
        with request_scope() as state:
            requested = await tools["request_approval"]("claim-1", 900, "large refund")
            status = await tools["check_approval"]("appr-1")
            refunded = await tools["process_refund"]("order-1", 900, approval_request_id="appr-1")
            return requested, status, refunded, dict(state)

    requested, status, refunded, state = asyncio.run(go())
    assert json.loads(requested)["approvalRequestId"] == "appr-1"
    assert json.loads(status) == {"status": "APPROVED"} and "hitl-token-xyz" not in status
    assert refunded == "done"
    refund_call = backend.calls[-1]
    assert refund_call["arguments"]["hitlApprovalToken"] == "hitl-token-xyz"
    assert state["approval_tokens"] == {"appr-1": "hitl-token-xyz"}


@pytest.mark.parametrize("reply", [{"status": "PENDING"}, {"status": "REJECTED"}, {"status": "APPROVED"}, {"status": "APPROVED", "approvalToken": ""}])
def test_only_an_approved_reply_with_a_token_unlocks_refunds(reply):
    backend = Backend(reply)
    tools = setup(backend)

    async def go():
        with request_scope():
            await tools["check_approval"]("appr-1")
            await tools["process_refund"]("order-1", 500, approval_request_id="appr-1")

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert all(c["name"] != REFUND_TOOL for c in backend.calls)


def test_approvals_do_not_carry_over_between_requests():
    backend = Backend()
    tools = setup(backend)

    async def first():
        with request_scope():
            await tools["check_approval"]("appr-1")

    async def second():
        with request_scope():
            await tools["process_refund"]("order-1", 500, approval_request_id="appr-1")

    asyncio.run(first())
    with pytest.raises(ShieldError):
        asyncio.run(second())


def test_no_tool_lets_the_model_pass_a_token():
    tools = setup(Backend())
    assert set(tools) == {"process_refund", "disburse_payment", "request_approval", "check_approval"}
    for name, tool in tools.items():
        properties = tool.tool_spec["inputSchema"]["json"]["properties"]
        assert not any("token" in p.lower() for p in properties), name


@pytest.mark.parametrize("amount", [0, -5, math.nan, math.inf, 100_001, 1e12])
def test_amounts_are_range_checked(amount):
    backend = Backend()
    tools = setup(backend)

    async def go():
        with request_scope():
            await tools["process_refund"]("order-1", amount)

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert backend.calls == []


@pytest.mark.parametrize("order_id", ["", "../x", "a b", "x" * 65])
def test_identifiers_are_validated(order_id):
    backend = Backend()
    tools = setup(backend)

    async def go():
        with request_scope():
            await tools["process_refund"](order_id, 10)

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert backend.calls == []


def test_disbursement_goes_through_the_gateway_only():
    backend = Backend()
    tools = setup(backend)

    async def go():
        with request_scope():
            return await tools["disburse_payment"]("claim-1", 120)

    asyncio.run(go())
    assert backend.calls == [{"name": DISBURSE_TOOL, "arguments": {"claimId": "claim-1", "amountUsd": 120}}]
