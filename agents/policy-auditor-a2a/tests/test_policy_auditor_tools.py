import asyncio
import json

import pytest

from policy_auditor_a2a.definition import APPROVE_TOOL, DEFINITION, findings_are_compliant
from strands_agentcore_shield.errors import ShieldError
from strands_agentcore_shield.specialist_runtime import ToolContext
from strands_agentcore_shield.testing import TEST_REGION, gateway_reply, mock_gateway, request_scope

VALID = {"assessments": [{"automatedReasoningPolicy": {"findings": [{"valid": {"translation": {}}}]}}]}
INVALID = {"assessments": [{"automatedReasoningPolicy": {"findings": [{"invalid": {"translation": {}}}]}}]}


@pytest.mark.parametrize(
    "response,expected",
    [
        (VALID, True),
        (INVALID, False),
        ({}, False),
        ({"assessments": []}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": []}}]}, False),
        ({"assessments": [{"contentPolicy": {}}]}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": [{"valid": {}}, {"invalid": {}}]}}]}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": [{"valid": {}}, {"satisfiable": {}}]}}]}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": [{"tooComplex": {}}]}}]}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": [{"translationAmbiguous": {}}]}}]}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": [{"noTranslations": {}}]}}]}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": [{"valid": {}, "invalid": {}}]}}]}, False),
        ({"assessments": [{"automatedReasoningPolicy": {"findings": [{"valid": {}}]}}, {"automatedReasoningPolicy": {"findings": [{"impossible": {}}]}}]}, False),
    ],
)
def test_only_all_valid_findings_are_compliant(response, expected):
    assert findings_are_compliant(response) is expected


class FakeRuntime:
    def __init__(self, response):
        self.response, self.calls = response, []

    def apply_guardrail(self, **kw):
        self.calls.append(kw)
        return self.response


def setup(runtime, handler):
    gateway = mock_gateway(handler, DEFINITION.gateway_tools)
    values = {"guardrail_id": "gr-1", "guardrail_version": "3"}
    ctx = ToolContext(gateway, values, TEST_REGION, lambda service: runtime)
    return {t.tool_name: t for t in DEFINITION.build_tools(ctx)}


def test_approval_needs_a_compliance_check_in_the_same_request():
    calls = []
    tools = setup(FakeRuntime(VALID), lambda r: calls.append(r) or gateway_reply("approved"))

    async def go():
        with request_scope():
            await tools["approve_claim"]("claim-1")

    with pytest.raises(ShieldError, match="compliance"):
        asyncio.run(go())
    assert calls == []


def test_compliant_claim_is_approved_through_the_gateway():
    runtime = FakeRuntime(VALID)
    seen = []
    tools = setup(runtime, lambda r: seen.append(r) or gateway_reply("approved"))

    async def go():
        with request_scope("obo-9"):
            verdict = await tools["check_claim_compliance"]("claim-1", "Refund 120 USD within 10 days, item returned")
            return verdict, await tools["approve_claim"]("claim-1"), await _other(tools)

    async def _other(tools):
        with pytest.raises(ShieldError):
            await tools["approve_claim"]("claim-2")  # a different claim was never checked
        return "ok"

    verdict, approval, _ = asyncio.run(go())
    assert verdict == "COMPLIANT" and approval == "approved"
    assert runtime.calls[0]["guardrailIdentifier"] == "gr-1" and runtime.calls[0]["guardrailVersion"] == "3"
    assert runtime.calls[0]["source"] == "OUTPUT"
    body = json.loads(seen[0].content)
    assert body["params"] == {"name": APPROVE_TOOL, "arguments": {"claimId": "claim-1"}}
    assert seen[0].headers["authorization"] == "Bearer obo-9"


def test_a_failed_recheck_revokes_the_earlier_pass():
    runtime = FakeRuntime(VALID)
    calls = []
    tools = setup(runtime, lambda r: calls.append(r) or gateway_reply("approved"))

    async def go():
        with request_scope():
            assert await tools["check_claim_compliance"]("c1", "text") == "COMPLIANT"
            runtime.response = INVALID
            assert await tools["check_claim_compliance"]("c1", "changed text") == "NOT_COMPLIANT"
            await tools["approve_claim"]("c1")

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert calls == []


@pytest.mark.parametrize("claim_id", ["", "../x", "a b", "x" * 65, "a;b"])
def test_claim_ids_are_validated(claim_id):
    tools = setup(FakeRuntime(VALID), lambda r: gateway_reply("x"))

    async def go():
        with request_scope():
            await tools["check_claim_compliance"](claim_id, "text")

    with pytest.raises(ShieldError):
        asyncio.run(go())


def test_state_does_not_carry_over_between_requests():
    tools = setup(FakeRuntime(VALID), lambda r: gateway_reply("approved"))

    async def first():
        with request_scope():
            await tools["check_claim_compliance"]("c1", "text")

    async def second():
        with request_scope():
            await tools["approve_claim"]("c1")

    asyncio.run(first())
    with pytest.raises(ShieldError):
        asyncio.run(second())


def test_only_the_approval_tool_is_reachable_through_the_gateway():
    assert DEFINITION.gateway_tools == {APPROVE_TOOL}
