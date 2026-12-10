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


ARN = "arn:aws:states:us-east-1:111122223333:execution:shield-hitl:0f0e0d0c-aaaa-bbbb-cccc-111122223333"
OTHER_ARN = "arn:aws:states:us-east-1:111122223333:execution:shield-hitl:99999999-aaaa-bbbb-cccc-111122223333"


def approved(token="hitl-token-xyz"):
    """What DescribeExecution returns once the state machine ended with an approval."""
    return {"status": "SUCCEEDED", "output": json.dumps({"status": "APPROVED", "approvalRequestId": "r-1", "approvalToken": token})}


class Backend:
    """A fake Gateway that records calls and answers per tool, shaped like the Step Functions connector."""

    def __init__(self, approval_reply=None):
        self.calls = []
        self.approval_reply = approval_reply or approved()

    def __call__(self, request):
        body = json.loads(request.content)["params"]
        self.calls.append(body)
        if body["name"] == CHECK_APPROVAL_TOOL:
            return gateway_reply(json.dumps(self.approval_reply))
        if body["name"] == REQUEST_APPROVAL_TOOL:
            return gateway_reply(json.dumps({"executionArn": ARN, "startDate": 1.0}))
        return gateway_reply("done")


def setup(backend):
    gateway = mock_gateway(backend, DEFINITION.gateway_tools)
    return {t.tool_name: t for t in DEFINITION.build_tools(ToolContext(gateway, {}, TEST_REGION, lambda s: object()))}


def test_gateway_tool_list_is_exactly_the_finance_and_approval_tools():
    assert DEFINITION.gateway_tools == {REFUND_TOOL, DISBURSE_TOOL, REQUEST_APPROVAL_TOOL, CHECK_APPROVAL_TOOL}
    assert REFUND_TOOL == "finance-tools___process_refund" and DISBURSE_TOOL == "finance-tools___disburse_payment"


def test_the_approval_tools_are_the_two_connector_actions_the_gateway_exposes():
    assert REQUEST_APPROVAL_TOOL == "hitl-approval___StartExecution" and CHECK_APPROVAL_TOOL == "hitl-approval___DescribeExecution"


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
            requested = await tools["request_approval"]("order-1", 900, "large refund")
            status = await tools["check_approval"](json.loads(requested)["approvalRequestId"])
            refunded = await tools["process_refund"]("order-1", 900, approval_request_id=ARN)
            return requested, status, refunded, dict(state)

    requested, status, refunded, state = asyncio.run(go())
    assert json.loads(requested) == {"approvalRequestId": ARN, "status": "PENDING"}
    assert json.loads(status) == {"status": "APPROVED"} and "hitl-token-xyz" not in status
    assert refunded == "done"
    refund_call = backend.calls[-1]
    assert refund_call["arguments"]["hitlApprovalToken"] == "hitl-token-xyz"
    assert state["approval_tokens"] == {ARN: "hitl-token-xyz"}
    start_call, describe_call = backend.calls[0], backend.calls[1]
    assert start_call["name"] == REQUEST_APPROVAL_TOOL and describe_call["name"] == CHECK_APPROVAL_TOOL
    workflow_input = json.loads(start_call["arguments"]["input"])
    assert workflow_input == {"subjectId": "order-1", "amountUsd": 900, "reason": "large refund"}  # the interceptor adds tenantId and requesterSub
    assert describe_call["arguments"] == {"executionArn": ARN}


def _ended(status, token=None):
    output = {"status": status, "approvalRequestId": "r-1"}
    if token is not None:
        output["approvalToken"] = token
    return {"status": "SUCCEEDED", "output": json.dumps(output)}


@pytest.mark.parametrize("reply", [
    {"status": "RUNNING"},
    _ended("REJECTED"),
    _ended("REJECTED", "hitl-token-xyz"),  # a token next to a rejection is ignored
    _ended("APPROVED"),
    _ended("APPROVED", ""),
    _ended("NOT_REQUIRED"),
    {"status": "FAILED"},
    {"status": "TIMED_OUT"},
    {"status": "ABORTED"},
])
def test_only_an_approved_reply_with_a_token_unlocks_refunds(reply):
    backend = Backend(reply)
    tools = setup(backend)

    async def go():
        with request_scope():
            await tools["check_approval"](ARN)
            await tools["process_refund"]("order-1", 500, approval_request_id=ARN)

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert all(c["name"] != REFUND_TOOL for c in backend.calls)


def test_approvals_do_not_carry_over_between_requests():
    backend = Backend()
    tools = setup(backend)

    async def first():
        with request_scope():
            await tools["check_approval"](ARN)

    async def second():
        with request_scope():
            await tools["process_refund"]("order-1", 500, approval_request_id=ARN)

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


@pytest.mark.parametrize("reply,expected", [
    ({"status": "RUNNING"}, "PENDING"),
    (_ended("APPROVED", "t-1"), "APPROVED"),
    (_ended("REJECTED"), "REJECTED"),
    (_ended("NOT_REQUIRED"), "EXPIRED"),
    ({"status": "FAILED"}, "EXPIRED"),
    ({"status": "TIMED_OUT"}, "EXPIRED"),
])
def test_check_approval_maps_the_execution_status_to_what_the_model_sees(reply, expected):
    tools = setup(Backend(reply))

    async def go():
        with request_scope():
            return await tools["check_approval"](ARN)

    assert json.loads(asyncio.run(go())) == {"status": expected}


@pytest.mark.parametrize("bad", ["appr-1", "", "arn:aws:states:us-east-1:111122223333:stateMachine:shield-hitl", "arn:aws:states:us-east-1:1111:execution:a:b", ARN + "/../x", ARN + " "])
def test_check_approval_refuses_an_id_that_is_not_an_execution_arn_before_the_gateway(bad):
    backend = Backend()
    tools = setup(backend)

    async def go():
        with request_scope():
            await tools["check_approval"](bad)

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert backend.calls == []


@pytest.mark.parametrize("reply", ["not json", "[]", json.dumps({"status": "SUCCEEDED", "output": "not json"}), json.dumps({"status": "WHAT"})])
def test_a_malformed_describe_reply_is_an_error_not_an_approval(reply):
    class Raw(Backend):
        def __call__(self, request):
            body = json.loads(request.content)["params"]
            self.calls.append(body)
            return gateway_reply(reply)

    tools = setup(Raw())
    seen = {}

    async def go():
        with request_scope() as state:
            try:
                await tools["check_approval"](ARN)
            finally:
                seen["tokens"] = state.get("approval_tokens")

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert seen["tokens"] is None


def test_a_start_reply_without_an_execution_arn_is_refused():
    class NoArn(Backend):
        def __call__(self, request):
            body = json.loads(request.content)["params"]
            self.calls.append(body)
            return gateway_reply(json.dumps({"executionArn": "appr-1"}))

    tools = setup(NoArn())

    async def go():
        with request_scope():
            await tools["request_approval"]("order-1", 900, "why")

    with pytest.raises(ShieldError):
        asyncio.run(go())


def test_a_payment_of_250_or_more_needs_an_approved_request_and_passes_the_token():
    backend = Backend()
    tools = setup(backend)

    async def refused():
        with request_scope():
            await tools["disburse_payment"]("claim-1", 250)

    with pytest.raises(ShieldError, match="approval"):
        asyncio.run(refused())
    assert backend.calls == []

    async def go():
        with request_scope():
            await tools["check_approval"](ARN)
            return await tools["disburse_payment"]("claim-1", 900, approval_request_id=ARN)

    assert asyncio.run(go()) == "done"
    assert backend.calls[-1] == {"name": DISBURSE_TOOL, "arguments": {"claimId": "claim-1", "amountUsd": 900, "hitlApprovalToken": "hitl-token-xyz"}}


def test_a_payment_under_the_threshold_sends_no_token():
    backend = Backend()
    tools = setup(backend)

    async def go():
        with request_scope():
            return await tools["disburse_payment"]("claim-1", 249)

    assert asyncio.run(go()) == "done"
    assert backend.calls[0]["arguments"] == {"claimId": "claim-1", "amountUsd": 249}


def test_an_approval_for_one_execution_does_not_unlock_another():
    tools = setup(Backend())

    async def go():
        with request_scope():
            await tools["check_approval"](ARN)
            await tools["process_refund"]("order-1", 500, approval_request_id=OTHER_ARN)

    with pytest.raises(ShieldError, match="approval"):
        asyncio.run(go())
