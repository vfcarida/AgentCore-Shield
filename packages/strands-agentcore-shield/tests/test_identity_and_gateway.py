import asyncio
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from strands_agentcore_shield.errors import (
    AuthenticationError,
    GatewayError,
    SecurityConfigurationError,
)
from strands_agentcore_shield.gateway_client import GatewayClient
from strands_agentcore_shield.request_identity import (
    JwtVerifier,
    SecurityContext,
    bearer_from_header,
    validate_session_id,
)
from strands_agentcore_shield.testing import (
    TEST_GATEWAY_URL,
    TEST_REGION,
    gateway_reply,
    mock_gateway,
    request_scope,
)

ISS, AUD = "https://idp.example.com/", "shield-api"
KEY = ec.generate_private_key(ec.SECP256R1())
OTHER = ec.generate_private_key(ec.SECP256R1())


def token(key=KEY, **over):
    claims = {"iss": ISS, "aud": AUD, "sub": "u1", "tenant_id": "t1", "scope": "a b", "exp": int(time.time()) + 300}
    claims.update(over)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, key, algorithm="ES256", headers={"kid": "k"})


def verifier(**kw):
    return JwtVerifier(ISS, AUD, lambda t: KEY.public_key(), **kw)


def test_valid_token():
    claims = verifier().verify(token())
    assert (claims.subject, claims.tenant_id, claims.scopes) == ("u1", "t1", frozenset({"a", "b"}))
    assert asyncio.run(verifier().averify(token(scope=None, scp=["x"]))).scopes == frozenset({"x"})


@pytest.mark.parametrize(
    "tok",
    [
        token(key=OTHER),
        token(iss="https://evil.example.com/"),
        token(aud="other"),
        token(aud="other", client_id=AUD, token_use="access"),  # a wrong aud is not rescued by client_id
        token(aud=None),  # no aud and no client_id
        token(aud=None, client_id=AUD, token_use="id"),
        token(aud=None, client_id="other", token_use="access"),
        token(aud=[]),
        token(exp=int(time.time()) - 600),
        token(exp=None),
        token(sub=None),
        token(tenant_id=None),
        token(tenant_id=""),
        "not-a-jwt",
        jwt.encode({"iss": ISS, "aud": AUD, "sub": "u", "tenant_id": "t", "exp": int(time.time()) + 99}, "k" * 40, algorithm="HS256"),
    ],
)
def test_bad_tokens_are_denied_without_detail(tok):
    with pytest.raises(AuthenticationError) as exc:
        verifier().verify(tok)
    assert str(exc.value) == "authentication failed"


def test_a_cognito_access_token_names_the_audience_in_client_id():
    # Cognito access tokens carry client_id and token_use, never aud (first live run).
    claims = verifier().verify(token(aud=None, client_id=AUD, token_use="access"))
    assert claims.subject == "u1"
    assert verifier().verify(token(aud=["x", AUD])).subject == "u1"


def test_resolver_failure_is_a_denial():
    def boom(_):
        raise RuntimeError("jwks down")

    with pytest.raises(AuthenticationError):
        JwtVerifier(ISS, AUD, boom).verify(token())


@pytest.mark.parametrize("issuer,audience", [("", AUD), ("http://idp.example.com", AUD), (ISS, ""), (ISS, "  ")])
def test_verifier_requires_issuer_and_audience(issuer, audience):
    with pytest.raises(SecurityConfigurationError):
        JwtVerifier(issuer, audience, lambda t: KEY.public_key())


def test_alg_none_is_not_configurable():
    with pytest.raises(SecurityConfigurationError):
        JwtVerifier(ISS, AUD, lambda t: KEY.public_key(), algorithms=("none",))


@pytest.mark.parametrize("value", [None, "", "Bearer", "Bearer ", "Basic abc", "Bearer a b", "Bearer " + "a" * 9000])
def test_bad_authorization_headers(value):
    with pytest.raises(AuthenticationError):
        bearer_from_header(value)


def test_bearer_header_ok():
    assert bearer_from_header("bearer abc.def.ghi") == "abc.def.ghi"


def test_session_id_boundary():
    assert validate_session_id("a" * 33) == "a" * 33
    for bad in (None, "", "a" * 32, "a" * 33 + " ", "-" + "a" * 40):
        with pytest.raises(ValueError):
            validate_session_id(bad)


def test_public_context_hides_token():
    ctx = SecurityContext("u", "t", frozenset({"b", "a"}), "s" * 33, "blue", "r1", bearer_token="secret-token")
    assert "secret-token" not in repr(ctx) and "secret-token" not in str(ctx.public_dict())
    assert ctx.public_dict()["scopes"] == ["a", "b"]


TOOL = "triage-tools___search_runbooks"


def test_gateway_url_must_be_a_gateway_endpoint():
    ok = "https://gw-1.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
    GatewayClient(ok, "us-east-1", lambda: "t", [TOOL])
    for bad in (
        "http://gw-1.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
        "https://169.254.169.254/mcp",
        "https://evil.example.com/mcp",
        "https://gw-1.gateway.bedrock-agentcore.eu-west-1.amazonaws.com/mcp",
        "https://u:p@gw-1.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
        "https://gw-1.gateway.bedrock-agentcore.us-east-1.amazonaws.com.evil.example/mcp",
    ):
        with pytest.raises(SecurityConfigurationError):
            GatewayClient(bad, "us-east-1", lambda: "t", [TOOL])
    for tools in ([], ["no_target_separator"]):
        with pytest.raises(SecurityConfigurationError):
            GatewayClient(ok, "us-east-1", lambda: "t", tools)


def test_gateway_call_sends_bearer_and_jsonrpc():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return gateway_reply("hello")

    gw = mock_gateway(handler, [TOOL])

    async def go():
        with request_scope("tok-1"):
            return await gw.call_tool(TOOL, {"query": "q"})

    result = asyncio.run(go())
    assert result.text == "hello" and not result.is_error
    req = seen[0]
    assert req.headers["authorization"] == "Bearer tok-1"
    body = __import__("json").loads(req.content)
    assert body["method"] == "tools/call" and body["params"] == {"name": TOOL, "arguments": {"query": "q"}}
    assert str(req.url) == TEST_GATEWAY_URL


def test_gateway_fails_closed():
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(500)

    gw = mock_gateway(handler, [TOOL])

    async def go(name, scope):
        with scope:
            await gw.call_tool(name, {})

    with pytest.raises(GatewayError):  # tool not allowed
        asyncio.run(go("finance-tools___process_refund", request_scope("t")))
    with pytest.raises(GatewayError):  # no token
        asyncio.run(go(TOOL, request_scope(None)))
    assert calls == []
    with pytest.raises(GatewayError):  # HTTP error
        asyncio.run(go(TOOL, request_scope("t")))


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "x"}}),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json={"jsonrpc": "2.0", "id": 1}),
        httpx.Response(302, headers={"location": "https://169.254.169.254/"}),
    ],
)
def test_gateway_bad_replies(response):
    gw = mock_gateway(lambda r: response, [TOOL])

    async def go():
        with request_scope("t"):
            await gw.call_tool(TOOL, {})

    with pytest.raises(GatewayError):
        asyncio.run(go())


def test_region_constant():
    assert TEST_REGION == "us-east-1"
