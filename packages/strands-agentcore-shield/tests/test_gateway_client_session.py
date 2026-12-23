"""GatewayClient against the MCP session contract recorded on the live Gateway (fixtures/gateway_session_contract.json)."""

import asyncio
import hashlib
import json
from pathlib import Path

import httpx
import pytest
from strands_agentcore_shield.errors import GatewayError
from strands_agentcore_shield.gateway_client import (
    MCP_SESSION_HEADER,
    MCP_VERSION_HEADER,
    GatewayClient,
)
from strands_agentcore_shield.testing import TEST_GATEWAY_URL, TEST_REGION

CONTRACT = json.loads((Path(__file__).parent / "fixtures" / "gateway_session_contract.json").read_text(encoding="utf-8"))
REPLIES = {(e["request"]["method"], e["request"]["mcp_session_id"]): e["response"] for e in CONTRACT["exchanges"] if "note" not in e["request"]}
TOOL = "customer-db___query_customer"


class LiveGateway:
    """Replays the recorded contract. Issues one session per initialize and can end sessions."""

    def __init__(self, require_session: bool = True) -> None:
        self.require_session = require_session
        self.log: list[tuple[str, str | None, str | None]] = []
        self.sessions: dict[str, str] = {}  # session id -> token
        self.ended: set[str] = set()
        self._n = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        method = body["method"]
        session = request.headers.get(MCP_SESSION_HEADER)
        token = request.headers.get("authorization")
        self.log.append((method, session, request.headers.get(MCP_VERSION_HEADER)))
        if not self.require_session:
            if method == "initialize":
                return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-06-18"}})
            if method == "notifications/initialized":
                return httpx.Response(202)
            return httpx.Response(200, json=REPLIES[("tools/call", True)]["body"])
        if method == "initialize":
            self._n += 1
            sid = f"sess-{self._n}"
            self.sessions[sid] = token
            reply = REPLIES[("initialize", False)]
            return httpx.Response(reply["status"], json=reply["body"], headers={MCP_SESSION_HEADER: sid})
        if session is None:
            reply = REPLIES[(method, False)]
            return httpx.Response(reply["status"], json=reply["body"])
        if session in self.ended or session not in self.sessions:
            return httpx.Response(404)
        if method == "notifications/initialized":
            return httpx.Response(202)
        return httpx.Response(200, json=REPLIES[("tools/call", True)]["body"])

    def methods(self) -> list[str]:
        return [m for m, _, _ in self.log]


def client(gw: LiveGateway, tokens: list[str], **kw) -> GatewayClient:
    it = iter(tokens)
    current = {"t": tokens[0]}

    def token() -> str:
        return current["t"]

    c = GatewayClient(TEST_GATEWAY_URL, TEST_REGION, token, [TOOL], http_client=httpx.AsyncClient(transport=httpx.MockTransport(gw.handler)), **kw)
    c._next_token = lambda: current.__setitem__("t", next(it))  # type: ignore[attr-defined]
    next(it)
    return c


def call(c: GatewayClient) -> str:
    return asyncio.run(c.call_tool(TOOL, {"customerId": "c-1"})).text


def test_the_recorded_contract_is_what_the_fake_replays():
    assert CONTRACT["gateway_supported_versions"] == ["2025-03-26", "2025-06-18"]
    missing = REPLIES[("tools/call", False)]
    assert missing["status"] == 400 and missing["body"]["error"]["code"] == -32600


def test_a_session_requiring_gateway_gets_initialize_then_the_call_with_the_session():
    gw = LiveGateway()
    c = client(gw, ["tok-a"])
    assert call(c) == "<tool result>"
    assert gw.methods() == ["tools/call", "initialize", "notifications/initialized", "tools/call"]
    assert gw.log[2][1] == "sess-1" and gw.log[3][1] == "sess-1"
    assert gw.log[3][2] == "2025-06-18"  # MCP-Protocol-Version after initialization
    assert gw.log[0][1] is None and gw.log[1][1] is None  # initialize carries no session


def test_later_calls_reuse_the_session_and_a_new_token_opens_its_own_before_calling():
    gw = LiveGateway()
    c = client(gw, ["tok-a", "tok-b"])
    call(c)
    call(c)
    assert gw.methods()[4:] == ["tools/call"]
    c._next_token()  # type: ignore[attr-defined]
    call(c)
    # The client learned that this Gateway needs a session: no wasted call for the second token.
    assert gw.methods()[5:] == ["initialize", "notifications/initialized", "tools/call"]
    assert gw.log[-1][1] == "sess-2" and gw.sessions["sess-2"] == "Bearer tok-b"


def test_an_ended_session_is_replaced_once():
    gw = LiveGateway()
    c = client(gw, ["tok-a"])
    call(c)
    gw.ended.add("sess-1")
    assert call(c) == "<tool result>"
    assert gw.methods()[4:] == ["tools/call", "initialize", "notifications/initialized", "tools/call"]
    assert gw.log[-1][1] == "sess-2"


def test_a_second_refusal_is_an_error_not_a_loop():
    def always_missing(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["method"] == "initialize":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18"}}, headers={MCP_SESSION_HEADER: "s"})
        if body["method"] == "notifications/initialized":
            return httpx.Response(202)
        return httpx.Response(400, json=REPLIES[("tools/call", False)]["body"])

    c = GatewayClient(TEST_GATEWAY_URL, TEST_REGION, lambda: "t", [TOOL], http_client=httpx.AsyncClient(transport=httpx.MockTransport(always_missing)))
    with pytest.raises(GatewayError, match="status 400"):
        call(c)


def test_a_stateless_gateway_needs_no_session():
    gw = LiveGateway(require_session=False)
    c = client(gw, ["tok-a"])
    call(c)
    call(c)
    assert gw.methods() == ["tools/call", "tools/call"]
    assert all(s is None for _, s, _ in gw.log)


def test_other_400s_are_not_retried():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content)["method"])
        return httpx.Response(400, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "invalid params"}})

    c = GatewayClient(TEST_GATEWAY_URL, TEST_REGION, lambda: "t", [TOOL], http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with pytest.raises(GatewayError):
        call(c)
    assert seen == ["tools/call"]


def test_concurrent_first_calls_of_one_token_open_one_session():
    gw = LiveGateway()
    c = client(gw, ["tok-a"])

    async def go():
        return await asyncio.gather(*(c.call_tool(TOOL, {"customerId": "c-1"}) for _ in range(5)))

    results = asyncio.run(go())
    assert all(r.text == "<tool result>" for r in results)
    assert gw.methods().count("initialize") == 1


def test_sessions_are_keyed_by_a_hash_bounded_and_expire():
    now = [0.0]
    gw = LiveGateway()
    c = client(gw, ["tok-a", "tok-b", "tok-c"], max_sessions=2, session_ttl_seconds=100, clock=lambda: now[0])
    for _ in range(3):
        call(c)
        try:
            c._next_token()  # type: ignore[attr-defined]
        except StopIteration:
            break
    keys = list(c._sessions)
    assert len(keys) == 2 and all(len(k) == 64 for k in keys)
    assert hashlib.sha256(b"tok-a").hexdigest() not in keys  # the least recently used went first
    assert not any("tok-" in k for k in keys)  # never the raw token
    now[0] = 1000.0
    before = gw.methods().count("initialize")
    call(c)
    assert gw.methods().count("initialize") == before + 1  # an expired session is opened again


@pytest.mark.parametrize("bad", ["", "has space", "x" * 600, "caf\u00e9"])
def test_an_invalid_session_id_is_refused(bad):
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body["method"] == "initialize":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {}}, headers=[(MCP_SESSION_HEADER.encode(), bad.encode("utf-8"))])
        return httpx.Response(400, json=REPLIES[("tools/call", False)]["body"])

    c = GatewayClient(TEST_GATEWAY_URL, TEST_REGION, lambda: "t", [TOOL], http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with pytest.raises(GatewayError):
        call(c)


def test_a_single_event_stream_reply_is_read_and_more_events_are_refused():
    def reply(events: int):
        def handler(request: httpx.Request) -> httpx.Response:
            data = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "sse"}]}})
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=("event: message\ndata: " + data + "\n\n") * events)

        return GatewayClient(TEST_GATEWAY_URL, TEST_REGION, lambda: "t", [TOOL], http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)))

    assert call(reply(1)) == "sse"
    with pytest.raises(GatewayError):
        call(reply(2))
