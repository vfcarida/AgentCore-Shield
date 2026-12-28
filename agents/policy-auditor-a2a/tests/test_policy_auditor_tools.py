import asyncio
import json
from pathlib import Path

import pytest
from policy_auditor_a2a.definition import APPROVE_TOOL, CHECK_TOOL, DEFINITION
from strands_agentcore_shield.errors import ShieldError
from strands_agentcore_shield.specialist_runtime import ToolContext
from strands_agentcore_shield.testing import TEST_REGION, gateway_reply, mock_gateway, request_scope


def reply(verdict, claim_id="claim-1"):
    return gateway_reply(json.dumps({"claimId": claim_id, "verdict": verdict}))


class Gateway:
    """Answers the check tool with ``verdicts[claim]`` and the approval tool with "approved"."""

    def __init__(self, verdicts):
        self.verdicts, self.seen = verdicts, []

    def __call__(self, request):
        self.seen.append(request)
        params = json.loads(request.content)["params"]
        if params["name"] == CHECK_TOOL:
            claim = params["arguments"]["claimId"]
            return reply(self.verdicts.get(claim, "NOT_COMPLIANT"), claim)
        return gateway_reply("approved")

    def names(self):
        return [json.loads(r.content)["params"]["name"] for r in self.seen]


def no_aws(service):
    raise AssertionError(f"the policy auditor must not create an AWS client ({service})")


def setup(handler):
    gateway = mock_gateway(handler, DEFINITION.gateway_tools)
    ctx = ToolContext(gateway, {}, TEST_REGION, no_aws)
    return {t.tool_name: t for t in DEFINITION.build_tools(ctx)}


def test_approval_needs_a_compliance_check_in_the_same_request():
    gateway = Gateway({"claim-1": "COMPLIANT"})
    tools = setup(gateway)

    async def go():
        with request_scope():
            await tools["approve_claim"]("claim-1")

    with pytest.raises(ShieldError, match="compliance"):
        asyncio.run(go())
    assert gateway.seen == []


def test_the_check_and_the_approval_both_go_through_the_gateway():
    gateway = Gateway({"claim-1": "COMPLIANT"})
    tools = setup(gateway)

    async def go():
        with request_scope("obo-9"):
            verdict = await tools["check_claim_compliance"]("claim-1")
            approval = await tools["approve_claim"]("claim-1")
            with pytest.raises(ShieldError):
                await tools["approve_claim"]("claim-2")  # a different claim was never checked
            return verdict, approval

    assert asyncio.run(go()) == ("COMPLIANT", "approved")
    assert gateway.names() == [CHECK_TOOL, APPROVE_TOOL]
    check = json.loads(gateway.seen[0].content)["params"]
    assert check == {"name": CHECK_TOOL, "arguments": {"claimId": "claim-1"}}, "only the id is sent; the tool reads the stored text"
    assert all(r.headers["authorization"] == "Bearer obo-9" for r in gateway.seen)


def test_the_model_cannot_supply_the_claim_text():
    tools = setup(Gateway({"claim-1": "COMPLIANT"}))

    async def go():
        with request_scope():
            await tools["check_claim_compliance"]("claim-1", "Refund within 10 days, item returned")

    with pytest.raises(TypeError):
        asyncio.run(go())


@pytest.mark.parametrize("text", [
    "COMPLIANT",
    json.dumps({"claimId": "claim-2", "verdict": "COMPLIANT"}),
    json.dumps({"claimId": "claim-1", "verdict": "compliant"}),
    json.dumps({"claimId": "claim-1"}),
    json.dumps(["COMPLIANT"]),
])
def test_anything_but_an_exact_compliant_verdict_for_the_claim_is_not_compliant(text):
    tools = setup(lambda r: gateway_reply(text))

    async def go():
        with request_scope():
            return await tools["check_claim_compliance"]("claim-1")

    assert asyncio.run(go()) == "NOT_COMPLIANT"


def test_a_failed_recheck_revokes_the_earlier_pass():
    gateway = Gateway({"c1": "COMPLIANT"})
    tools = setup(gateway)

    async def go():
        with request_scope():
            assert await tools["check_claim_compliance"]("c1") == "COMPLIANT"
            gateway.verdicts["c1"] = "NOT_COMPLIANT"
            assert await tools["check_claim_compliance"]("c1") == "NOT_COMPLIANT"
            await tools["approve_claim"]("c1")

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert APPROVE_TOOL not in gateway.names()


@pytest.mark.parametrize("claim_id", ["", "../x", "a b", "x" * 65, "a;b"])
def test_claim_ids_are_validated(claim_id):
    gateway = Gateway({})
    tools = setup(gateway)

    async def go():
        with request_scope():
            await tools["check_claim_compliance"](claim_id)

    with pytest.raises(ShieldError):
        asyncio.run(go())
    assert gateway.seen == []


def test_state_does_not_carry_over_between_requests():
    tools = setup(Gateway({"c1": "COMPLIANT"}))

    async def first():
        with request_scope():
            await tools["check_claim_compliance"]("c1")

    async def second():
        with request_scope():
            await tools["approve_claim"]("c1")

    asyncio.run(first())
    with pytest.raises(ShieldError):
        asyncio.run(second())


def test_only_the_two_policy_auditor_tools_are_reachable_through_the_gateway():
    assert DEFINITION.gateway_tools == {CHECK_TOOL, APPROVE_TOOL}


def test_the_agent_code_never_calls_bedrock_directly():
    source = (Path(__file__).resolve().parents[1] / "src").rglob("*.py")
    for path in source:
        text = path.read_text(encoding="utf-8")
        assert "bedrock-runtime" not in text and "apply_guardrail" not in text and "aws_client(" not in text, path
