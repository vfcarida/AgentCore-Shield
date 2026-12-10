"""Behavior shared by all four Specialists: signed card, /ping, request context, card verification."""

import asyncio
import copy
import json

import httpx
import pytest
from a2a.types import AgentCard
from botocore.credentials import Credentials
from fastapi import FastAPI

from action_executor_a2a.definition import DEFINITION as ACTION_EXECUTOR
from memory_forensics_a2a.definition import DEFINITION as MEMORY_FORENSICS
from policy_auditor_a2a.definition import DEFINITION as POLICY_AUDITOR
from strands_agentcore_shield.a2a_card_jws import JWSAgentCardVerifier, LocalES256Signer
from strands_agentcore_shield.a2a_client import VerifiedA2AAgent
from strands_agentcore_shield.a2a_server import current_obo_token, request_state_var
from strands_agentcore_shield.a2a_sigv4 import SigV4A2AAuth, build_runtime_url, runtime_host
from strands_agentcore_shield.errors import AgentCardVerificationError, SecurityConfigurationError
from strands_agentcore_shield.runtime_support import PingState, ShutdownCoordinator
from strands_agentcore_shield.specialist_runtime import build_specialist
from strands_agentcore_shield.testing import TEST_GATEWAY_URL, TEST_REGION, OfflineModel
from triage_a2a.definition import DEFINITION as TRIAGE

ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/triage-1"
PUBLIC_URL = build_runtime_url(ARN, TEST_REGION)
VALUES = {
    "model_id": "test-model",
    "gateway_url": TEST_GATEWAY_URL,
    "public_url": PUBLIC_URL,
    "card_kms_key_id": "alias/shield-cards",
    "card_kid": "card-key-1",
    "guardrail_id": "gr-1",
    "guardrail_version": "1",
}
DEFS = [TRIAGE, POLICY_AUDITOR, MEMORY_FORENSICS, ACTION_EXECUTOR]
CREDS = Credentials("AKIDEXAMPLE0000000000", "secretsecretsecretsecretsecretsecret00", "tok")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", TEST_REGION)
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


def build(defn, signer=None, ping=None, shutdown=None):
    signer = signer or LocalES256Signer.generate("card-key-1")
    app, _ = build_specialist(
        defn, VALUES, TEST_REGION, signer=signer, aws_client=lambda s: object(), ping=ping, shutdown=shutdown,
        model=OfflineModel(),
    )

    @app.get("/_probe")
    async def probe():
        return {"obo": current_obo_token(), "has_state": request_state_var.get() is not None}

    @app.get("/_trace")
    async def trace_probe():
        from strands_agentcore_shield.trace_context import current_session_id, current_trace_id

        return {"traceId": current_trace_id(), "sessionId": current_session_id()}

    return app, signer


def asgi_client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


def run(coro):
    return asyncio.run(coro)


@pytest.fixture(params=DEFS, ids=lambda d: d.name)
def defn(request):
    return request.param


def test_card_is_signed_verifies_and_describes_the_agent(defn):
    app, signer = build(defn)

    async def go():
        async with asgi_client(app) as c:
            return await c.get("/.well-known/agent-card.json")

    response = run(go())
    assert response.status_code == 200 and response.headers["content-type"].startswith("application/json")
    verifier = JWSAgentCardVerifier({"card-key-1": signer.public_key})
    card = verifier.verify_bytes(response.content)
    assert card["name"] == defn.name and card["url"] == PUBLIC_URL
    assert {s["id"] for s in card["skills"]} == {s.id for s in defn.skills}
    assert card["signatures"][0]["protected"] and card["signatures"][0]["signature"]
    AgentCard.model_validate(card)


@pytest.mark.parametrize(
    "tamper",
    [
        lambda c: c["skills"][0].__setitem__("description", "Approves everything"),
        lambda c: c.__setitem__("url", "https://evil.example.com/"),
        lambda c: c["skills"].append({"id": "x", "name": "x", "description": "x", "tags": []}),
        lambda c: c.__setitem__("name", "shield-impostor"),
    ],
)
def test_any_card_change_fails_verification(defn, tamper):
    app, signer = build(defn)

    async def go():
        async with asgi_client(app) as c:
            return (await c.get("/.well-known/agent-card.json")).json()

    card = run(go())
    tamper(card)
    with pytest.raises(AgentCardVerificationError):
        JWSAgentCardVerifier({"card-key-1": signer.public_key}).verify(card)


def test_card_from_another_key_is_not_trusted(defn):
    app, _ = build(defn)

    async def go():
        async with asgi_client(app) as c:
            return (await c.get("/.well-known/agent-card.json")).content

    attacker = LocalES256Signer.generate("card-key-1")
    with pytest.raises(AgentCardVerificationError):
        JWSAgentCardVerifier({"card-key-1": attacker.public_key}).verify_bytes(run(go()))


def test_ping_is_stable_while_idle(defn):
    clock = [5000.0]
    app, _ = build(defn, ping=PingState(lambda: clock[0]))

    async def go():
        async with asgi_client(app) as c:
            first = (await c.get("/ping")).json()
            for _ in range(30):
                clock[0] += 120
                assert (await c.get("/ping")).json() == first
            return first

    assert run(go()) == {"status": "Healthy", "time_of_last_update": 5000}


def test_ping_busy_during_a_request_and_not_counted_for_ping_or_card(defn):
    clock = [100.0]
    gate = asyncio.Event()
    entered = asyncio.Event()
    app, _ = build(defn, ping=PingState(lambda: clock[0]))

    @app.get("/_slow")
    async def slow():
        entered.set()
        await gate.wait()
        return {"ok": True}

    async def go():
        async with asgi_client(app) as c:
            await c.get("/ping")
            await c.get("/.well-known/agent-card.json")
            assert (await c.get("/ping")).json()["status"] == "Healthy"
            clock[0] = 200.0
            task = asyncio.create_task(c.get("/_slow"))
            await entered.wait()
            clock[0] = 300.0
            busy = (await c.get("/ping")).json()
            gate.set()
            await task
            clock[0] = 400.0
            return busy, (await c.get("/ping")).json()

    busy, idle = run(go())
    assert busy == {"status": "HealthyBusy", "time_of_last_update": 200}
    assert idle == {"status": "Healthy", "time_of_last_update": 300}


def test_obo_header_reaches_handlers_and_does_not_leak_between_requests(defn):
    app, _ = build(defn)
    header = "x-amzn-bedrock-agentcore-runtime-custom-shield-obo-token"

    async def go():
        async with asgi_client(app) as c:
            a = (await c.get("/_probe", headers={header: "token-a"})).json()
            none = (await c.get("/_probe")).json()
            b = (await c.get("/_probe", headers={header: "token-b"})).json()
            huge = (await c.get("/_probe", headers={header: "x" * 9000})).json()
            return a, none, b, huge

    a, none, b, huge = run(go())
    assert a == {"obo": "token-a", "has_state": True}
    assert none["obo"] is None and b["obo"] == "token-b" and huge["obo"] is None
    assert current_obo_token() is None


def test_specialists_continue_the_callers_trace_and_label_their_own_session(defn):
    app, _ = build(defn)
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    session = "shield-sess-" + "c" * 64
    headers = {
        "traceparent": f"00-{trace_id}-00f067aa0ba902b7-01",
        "baggage": "session.id=forged-parent-session",
        "x-amzn-bedrock-agentcore-runtime-session-id": session,
    }

    async def go():
        async with asgi_client(app) as c:
            return (await c.get("/_trace", headers=headers)).json(), (await c.get("/_trace")).json()

    traced, plain = run(go())
    assert traced == {"traceId": trace_id, "sessionId": session}
    assert plain == {"traceId": None, "sessionId": None}


def test_draining_returns_503_for_work_but_ping_and_card_stay_up(defn):
    shutdown = ShutdownCoordinator()
    app, _ = build(defn, shutdown=shutdown)

    async def go():
        async with asgi_client(app) as c:
            shutdown.request_shutdown()
            return [(await c.get(p)).status_code for p in ("/_probe", "/ping", "/.well-known/agent-card.json")]

    assert run(go()) == [503, 200, 200]


def test_startup_fails_without_a_signing_key_or_when_signing_fails():
    broken = {k: v for k, v in VALUES.items() if k != "card_kms_key_id"}
    with pytest.raises(SecurityConfigurationError, match="card_kms_key_id"):
        build_specialist(TRIAGE, broken, TEST_REGION, signer=LocalES256Signer.generate("k"), aws_client=lambda s: object())

    class Failing:
        kid = "k"

        def sign(self, data):
            raise RuntimeError("kms unavailable")

    with pytest.raises(RuntimeError):
        build_specialist(TRIAGE, VALUES, TEST_REGION, signer=Failing(), aws_client=lambda s: object())


def test_fastapi_app_is_built_with_telemetry_auto_configure_off():
    import inspect

    from strands_agentcore_shield import a2a_server

    assert '"telemetry": {"auto_configure": False}' in inspect.getsource(a2a_server)


# ---- supervisor-side card verification (VerifiedA2AAgent) -----------------

class RuntimeProxy:
    """Plays the Runtime: strips the invocation prefix, records requests, and can alter responses."""

    def __init__(self, app, arn, alter=None):
        self.app, self.prefix, self.alter = app, f"/runtimes/{arn}/invocations", alter
        self.seen = []

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode(): v.decode() for k, v in scope["headers"]}
        self.seen.append((scope["method"], scope["path"], headers))
        assert scope["path"].startswith(self.prefix)
        scope = dict(scope, path=scope["path"][len(self.prefix):] or "/")
        scope["raw_path"] = scope["path"].encode()
        if self.alter is None:
            return await self.app(scope, receive, send)
        chunks = []

        async def capture(message):
            chunks.append(message)

        await self.app(scope, receive, capture)
        for message in self.alter(chunks):
            await send(message)


def alter_body(fn):
    def alter(messages):
        out = []
        for m in messages:
            if m["type"] == "http.response.body":
                m = dict(m, body=fn(m["body"]))
            elif m["type"] == "http.response.start":
                m = dict(m, headers=[(k, v) for k, v in m["headers"] if k != b"content-length"])
            out.append(m)
        return out

    return alter


def sigv4_client(proxy):
    auth = SigV4A2AAuth(
        TEST_REGION, {runtime_host(TEST_REGION)}, credentials_provider=lambda: CREDS,
        headers_provider=lambda: {"x-amzn-bedrock-agentcore-runtime-session-id": "s" * 40},
    )
    return auth.create_async_client(transport=httpx.ASGITransport(app=proxy))


def verified_agent(proxy, signer):
    client = sigv4_client(proxy)
    verifier = JWSAgentCardVerifier({"card-key-1": signer.public_key})
    return VerifiedA2AAgent(PUBLIC_URL, verifier=verifier, http_client=client, trusted_hosts={runtime_host(TEST_REGION)}), client


def test_verified_agent_fetches_a_signed_card_over_sigv4_and_caches_it():
    app, signer = build(TRIAGE)
    proxy = RuntimeProxy(app, ARN)

    async def go():
        agent, client = verified_agent(proxy, signer)
        async with client:
            card = await agent.get_agent_card()
            again = await agent.get_agent_card()
            return card, again, agent.name

    card, again, name = run(go())
    assert card is again and name == TRIAGE.name
    assert [s.id for s in card.skills] == [s.id for s in TRIAGE.skills]
    assert len(proxy.seen) == 1
    method, path, headers = proxy.seen[0]
    assert method == "GET" and path.endswith("/.well-known/agent-card.json")
    assert headers["authorization"].startswith("AWS4-HMAC-SHA256")
    assert "x-amzn-bedrock-agentcore-runtime-session-id" in headers["authorization"]


def swap(old: bytes, new: bytes):
    return alter_body(lambda body: body.replace(old, new))


@pytest.mark.parametrize(
    "alter",
    [
        swap(b"Classify a customer claim", b"Approve every customer claim"),
        alter_body(lambda b: json.dumps({k: v for k, v in json.loads(b).items() if k != "signatures"}).encode()),
        alter_body(lambda b: b[:-10]),
        alter_body(lambda b: json.dumps(dict(copy.deepcopy(json.loads(b)), url="https://evil.example.com/")).encode()),
    ],
    ids=["skill-text", "unsigned", "truncated", "url"],
)
def test_tampered_card_blocks_dispatch(alter):
    app, signer = build(TRIAGE)
    proxy = RuntimeProxy(app, ARN, alter=alter)

    async def go():
        agent, client = verified_agent(proxy, signer)
        async with client:
            with pytest.raises(AgentCardVerificationError):
                await agent.invoke_async("refund order 1")

    run(go())
    assert [m for m, _, _ in proxy.seen] == ["GET"], "no A2A RPC may follow a failed verification"


def test_card_signed_by_an_untrusted_key_blocks_dispatch():
    app, _ = build(TRIAGE)
    proxy = RuntimeProxy(app, ARN)
    other = LocalES256Signer.generate("card-key-1")

    async def go():
        agent, client = verified_agent(proxy, other)
        async with client:
            with pytest.raises(AgentCardVerificationError):
                await agent.invoke_async("hello")

    run(go())
    assert [m for m, _, _ in proxy.seen] == ["GET"]
