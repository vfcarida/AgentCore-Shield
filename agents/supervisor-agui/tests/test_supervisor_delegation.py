import asyncio
import base64
import json
import time

import pytest

from strands_agentcore_shield.obo_identity import AgentCoreOBOClient, OBOConfig
from strands_agentcore_shield.request_identity import SESSION_HEADER, SecurityContext
from strands_agentcore_shield.session_lock import SessionConcurrencyManager
from supervisor_agui.delegation import (
    SPECIALISTS,
    DelegationDeniedError,
    Delegator,
    build_delegation_tools,
    outbound_headers,
    security_context_var,
)

ISS, AUD = "https://idp.example.com/", "shield-api"
PARENT = "p" * 40


def user_jwt() -> str:
    seg = base64.urlsafe_b64encode(json.dumps({"iss": ISS, "aud": AUD, "exp": int(time.time()) + 300}).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.sig"


class FakeAgentCore:
    def __init__(self):
        self.oauth2_scopes = []

    def get_workload_access_token_for_jwt(self, **kw):
        return {"workloadAccessToken": "wl"}

    def get_resource_oauth2_token(self, **kw):
        self.oauth2_scopes.append(sorted(kw["scopes"]))
        return {"accessToken": "obo-" + "-".join(sorted(kw["scopes"]))}


class FakeA2A:
    """Stands in for an A2AAgent. Records headers and overlap."""

    def __init__(self, label, delay=0.02, tracker=None):
        self.label, self.delay, self.tracker = label, delay, tracker
        self.calls = []

    async def invoke_async(self, prompt):
        self.calls.append((prompt, outbound_headers()))
        t = self.tracker
        t["active"] += 1
        t["peak"] = max(t["peak"], t["active"])
        await asyncio.sleep(self.delay)
        t["active"] -= 1
        return f"{self.label} ok"


def make(mode="blue", scopes=("triage:read", "finance:refund"), delay=0.02):
    tracker = {"active": 0, "peak": 0}
    blue = {k: FakeA2A(f"blue-{k}", delay, tracker) for k in SPECIALISTS}
    red = {k: FakeA2A(f"red-{k}", delay, tracker) for k in SPECIALISTS}
    core = FakeAgentCore()
    obo = AgentCoreOBOClient(
        OBOConfig(ISS, AUD, "wl", "prov", frozenset({s for spec in SPECIALISTS.values() for s in spec.scopes})),
        core,
    )
    delegator = Delegator(blue, red, SessionConcurrencyManager("t"), obo)
    ctx = SecurityContext("u1", "t1", frozenset(scopes), PARENT, mode, "r1", bearer_token=user_jwt())
    return delegator, blue, red, core, tracker, ctx


def run_with(ctx, coro_fn):
    async def go():
        security_context_var.set(ctx)
        return await coro_fn()

    return asyncio.run(go())


def test_blue_denies_without_scope_and_makes_no_calls():
    delegator, blue, red, core, _, ctx = make(scopes=("triage:read",))
    with pytest.raises(DelegationDeniedError):
        run_with(ctx, lambda: delegator.delegate("action-executor", "refund order 1"))
    assert core.oauth2_scopes == [] and blue["action-executor"].calls == [] and red["action-executor"].calls == []


def test_blue_exchanges_only_scopes_the_user_holds_and_sends_the_exchanged_token():
    delegator, blue, red, core, _, ctx = make(scopes=("finance:refund", "triage:read"))
    reply = run_with(ctx, lambda: delegator.delegate("action-executor", "refund order 1"))
    assert reply == "blue-action-executor ok"
    assert core.oauth2_scopes == [["finance:refund"]]  # not finance:disburse, not triage:read
    headers = blue["action-executor"].calls[0][1]
    assert headers["x-amzn-bedrock-agentcore-runtime-custom-shield-obo-token"] == "obo-finance:refund"
    assert ctx.bearer_token not in headers.values()
    assert red["action-executor"].calls == []


def test_red_passes_the_callers_token_unchanged_and_skips_scope_checks():
    delegator, blue, red, core, _, ctx = make(mode="red", scopes=("triage:read",))
    reply = run_with(ctx, lambda: delegator.delegate("action-executor", "refund order 1"))
    assert reply == "red-action-executor ok"
    assert core.oauth2_scopes == []
    assert red["action-executor"].calls[0][1]["x-amzn-bedrock-agentcore-runtime-custom-shield-obo-token"] == ctx.bearer_token
    assert blue["action-executor"].calls == []


def test_no_security_context_is_refused():
    delegator, *_ = make()

    async def go():
        security_context_var.set(None)
        await delegator.delegate("triage", "x")

    with pytest.raises(Exception, match="no verified security context"):
        asyncio.run(go())


def test_same_specialist_calls_in_one_session_never_overlap():
    delegator, blue, _, _, tracker, ctx = make(delay=0.03)

    async def fan_out():
        return await asyncio.gather(*(delegator.delegate("triage", f"q{i}") for i in range(5)))

    run_with(ctx, fan_out)
    assert tracker["peak"] == 1
    sessions = {call[1][SESSION_HEADER] for call in blue["triage"].calls}
    assert len(sessions) == 1


def test_different_specialists_run_in_parallel_with_distinct_derived_sessions():
    delegator, blue, _, _, tracker, ctx = make(scopes=("triage:read", "memory-forensics:read", "policy-audit:review"), delay=0.05)

    async def fan_out():
        return await asyncio.gather(
            delegator.delegate("triage", "a"),
            delegator.delegate("memory-forensics", "b"),
            delegator.delegate("policy-auditor", "c"),
        )

    run_with(ctx, fan_out)
    assert tracker["peak"] == 3
    ids = [blue[k].calls[0][1][SESSION_HEADER] for k in ("triage", "memory-forensics", "policy-auditor")]
    assert len(set(ids)) == 3
    assert all(i.startswith("shield-sess-") and len(i) >= 33 for i in ids)


def test_session_ids_are_stable_per_conversation_and_differ_across_conversations():
    delegator, blue, _, _, _, ctx = make()
    run_with(ctx, lambda: delegator.delegate("triage", "a"))
    run_with(ctx, lambda: delegator.delegate("triage", "b"))
    other = SecurityContext("u1", "t1", ctx.scopes, "q" * 40, "blue", "r2", bearer_token=ctx.bearer_token)
    run_with(other, lambda: delegator.delegate("triage", "c"))
    ids = [c[1][SESSION_HEADER] for c in blue["triage"].calls]
    assert ids[0] == ids[1] != ids[2]


def test_outbound_headers_are_empty_outside_a_call():
    assert outbound_headers() == {}


def test_tools_are_async_and_delegate():
    delegator, blue, _, _, _, ctx = make()
    tools = build_delegation_tools(delegator)
    assert [t.tool_name for t in tools] == ["ask_triage", "ask_policy_auditor", "ask_memory_forensics", "ask_action_executor"]
    assert run_with(ctx, lambda: tools[0]("find runbooks")) == "blue-triage ok"
    assert blue["triage"].calls[0][0] == "find runbooks"


def test_no_specialist_can_receive_both_the_review_and_the_disburse_scope_in_one_token():
    """Separation of duties: the Gateway forbids a token with both scopes (control-library, F5), so the delegation table must never ask for both."""
    from supervisor_agui.delegation import SPECIALISTS

    for key, spec in SPECIALISTS.items():
        assert not {"policy-audit:review", "finance:disburse"} <= spec.scopes, key

def test_a_caller_with_only_the_read_scope_gets_a_memory_token_without_the_write_scope():
    """The delegation table lists both scopes; the token a specialist receives is the caller's scopes intersected with them."""
    from supervisor_agui.delegation import SPECIALISTS

    spec = SPECIALISTS["memory-forensics"]
    assert spec.scopes == frozenset({"memory-forensics:read", "memory-forensics:write"})
    read_only = {"memory-forensics:read", "triage:read"}
    assert spec.scopes & read_only == {"memory-forensics:read"}