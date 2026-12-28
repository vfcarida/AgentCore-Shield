"""Client for AgentCore Gateway MCP tools.

Agents reach tools only through the Gateway. This client checks the Gateway URL at
construction, allows only named tools, needs a bearer token for every call, and does not
follow redirects.

MCP sessions (Streamable HTTP, MCP 2025-03-26 and 2025-06-18). The deployed Gateway refuses
``tools/call`` without ``Mcp-Session-Id`` (HTTP 400, JSON-RPC -32600, first live run,
2026-12-21; ``tests/fixtures/gateway_session_contract.json``). A stateless Gateway (MCP
2026-07-28) needs no session. So the client sends ``tools/call`` as is; on the session error
it runs ``initialize`` and ``notifications/initialized``, keeps the session id, and retries
once. After the first session error it opens a session before the first call of each new
token. On HTTP 404 for a session it starts a new one, as the specification requires.
Sessions are per bearer token (an on-behalf-of token differs per delegation), keyed by the
token's SHA-256, never by the token itself, and held in a small LRU with a TTL.
"""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import json
import re
import time
from collections import OrderedDict
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from .a2a_sigv4 import is_blocked_address
from .errors import GatewayError, SecurityConfigurationError
from .trace_context import current_session_id, is_valid_session_id, outbound_headers

_TOOL_NAME = re.compile(r"[a-z0-9][a-z0-9-]*___[A-Za-z0-9_-]+")
_MAX_RESPONSE_BYTES = 1_000_000
# A policy engine that holds a temporal (Dogwood) policy needs this header on every request; the history of a
# session is what "approved earlier in this session" is checked against. The value is the runtime session.
POLICY_SESSION_HEADER = "x-amzn-bedrock-agentcore-policy-session-id"
MCP_SESSION_HEADER = "Mcp-Session-Id"
MCP_VERSION_HEADER = "MCP-Protocol-Version"
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
_SESSION_ID = re.compile(r"[\x21-\x7e]{1,512}")  # visible ASCII (MCP transports, session management)
_CLIENT_INFO = {"name": "strands-agentcore-shield", "version": "0.1.0"}


@dataclass
class _Session:
    session_id: str | None
    protocol_version: str
    created: float


@dataclass(frozen=True)
class GatewayToolResult:
    """Result of a Gateway tool call."""

    text: str
    is_error: bool


def gateway_host_pattern(region: str) -> re.Pattern[str]:
    """Return the pattern for Gateway host names in ``region``."""
    return re.compile(rf"[a-z0-9-]+\.gateway\.bedrock-agentcore\.{re.escape(region)}\.amazonaws\.com")


class GatewayClient:
    """Call tools through one AgentCore Gateway."""

    def __init__(
        self,
        url: str,
        region: str,
        token_provider: Callable[[], str | None],
        allowed_tools: Collection[str],
        http_client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
        protocol_version: str = DEFAULT_PROTOCOL_VERSION,
        max_sessions: int = 256,
        session_ttl_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create a client.

        Args:
            url: Gateway MCP URL (https, Gateway host for ``region``).
            region: AWS region of the Gateway.
            token_provider: Returns the bearer token for the current request, or None.
            allowed_tools: Tool names this agent may call (``<target>___<tool>``).
            http_client: Optional client, for tests. Redirects are never followed.
            timeout: Per-call timeout in seconds.
            protocol_version: MCP version offered in ``initialize``.
            max_sessions: How many token sessions to keep (least recently used goes first).
            session_ttl_seconds: Age after which a session is opened again. Below the
                Gateway session timeout.
            clock: Monotonic clock, for tests.

        Raises:
            SecurityConfigurationError: If the URL is not a Gateway URL for ``region`` or
                the tool list is empty or malformed.
        """
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if (
            parts.scheme != "https"
            or parts.username
            or parts.password
            or is_blocked_address(host)
            or not gateway_host_pattern(region).fullmatch(host)
        ):
            raise SecurityConfigurationError("gateway URL is not an https Gateway endpoint for the region")
        tools = frozenset(allowed_tools)
        if not tools or not all(_TOOL_NAME.fullmatch(t) for t in tools):
            raise SecurityConfigurationError("allowed_tools must be non-empty names like 'target___tool'")
        self._url = url
        self._token = token_provider
        self._allowed = tools
        self._http = http_client or httpx.AsyncClient(timeout=timeout, follow_redirects=False)
        self._owns_http = http_client is None
        self._ids = itertools.count(1)
        self._protocol_version = protocol_version
        self._max_sessions = max(1, max_sessions)
        self._session_ttl = session_ttl_seconds
        self._clock = clock
        self._sessions: OrderedDict[str, _Session] = OrderedDict()
        self._locks: dict[str, tuple[asyncio.AbstractEventLoop, asyncio.Lock]] = {}
        self._needs_session = False

    @property
    def allowed_tools(self) -> frozenset[str]:
        """The tool names this client may call."""
        return self._allowed

    async def aclose(self) -> None:
        """Close the HTTP client if this object created it."""
        if self._owns_http:
            await self._http.aclose()

    @staticmethod
    def _headers(token: str, session: _Session | None = None) -> dict[str, str]:
        headers = {
            **outbound_headers(),
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
        }
        policy_session = current_session_id()
        if policy_session is not None and is_valid_session_id(policy_session):
            headers[POLICY_SESSION_HEADER] = policy_session
        if session is not None:
            headers[MCP_VERSION_HEADER] = session.protocol_version
            if session.session_id is not None:
                headers[MCP_SESSION_HEADER] = session.session_id
        return headers

    # ---- MCP sessions ---------------------------------------------------------------------

    def _lock(self, key: str) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        held = self._locks.get(key)
        if held is None or held[0] is not loop:  # an asyncio.Lock belongs to one event loop
            held = (loop, asyncio.Lock())
            self._locks[key] = held
        return held[1]

    def _cached(self, key: str) -> _Session | None:
        session = self._sessions.get(key)
        if session is None:
            return None
        if self._clock() - session.created > self._session_ttl:
            self._forget(key)
            return None
        self._sessions.move_to_end(key)
        return session

    def _forget(self, key: str) -> None:
        self._sessions.pop(key, None)
        self._locks.pop(key, None)

    async def _post(self, payload: Mapping[str, Any], headers: Mapping[str, str]) -> httpx.Response:
        try:
            return await self._http.post(self._url, json=dict(payload), headers=dict(headers), follow_redirects=False)
        except httpx.HTTPError:
            raise GatewayError("gateway request failed") from None

    async def _open_session(self, key: str, token: str) -> _Session:
        """Run ``initialize`` and ``notifications/initialized`` once for ``key``."""
        async with self._lock(key):
            cached = self._cached(key)
            if cached is not None:
                return cached
            init = {
                "jsonrpc": "2.0",
                "id": next(self._ids),
                "method": "initialize",
                "params": {"protocolVersion": self._protocol_version, "capabilities": {}, "clientInfo": _CLIENT_INFO},
            }
            response = await self._post(init, self._headers(token))
            if response.status_code != 200 or len(response.content) > _MAX_RESPONSE_BYTES:
                raise GatewayError(f"gateway initialize returned status {response.status_code}")
            body = _reply_json(response)
            result = body.get("result") if isinstance(body, dict) else None
            if not isinstance(result, dict) or "error" in body:
                raise GatewayError("gateway initialize failed")
            version = result.get("protocolVersion")
            raw_id = response.headers.get(MCP_SESSION_HEADER)
            if raw_id is not None and not _SESSION_ID.fullmatch(raw_id):
                raise GatewayError("gateway returned an invalid session id")
            session = _Session(raw_id, version if isinstance(version, str) and version else self._protocol_version, self._clock())
            notice = await self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}, self._headers(token, session))
            if notice.status_code not in (200, 202, 204):
                raise GatewayError(f"gateway initialized notification returned status {notice.status_code}")
            self._sessions[key] = session
            while len(self._sessions) > self._max_sessions:
                oldest, _ = self._sessions.popitem(last=False)
                self._locks.pop(oldest, None)
            return session

    async def call_tool(self, name: str, arguments: Mapping[str, Any]) -> GatewayToolResult:
        """Call ``name`` with ``arguments``.

        Raises:
            GatewayError: If the tool is not allowed, no token is available, the Gateway
                answers with an error status, or the reply is malformed.
        """
        if name not in self._allowed:
            raise GatewayError("tool is not allowed for this agent")
        token = self._token()
        if not token:
            raise GatewayError("no on-behalf-of token for this request")
        key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        payload = {
            "jsonrpc": "2.0",
            "id": next(self._ids),
            "method": "tools/call",
            "params": {"name": name, "arguments": dict(arguments)},
        }
        session = self._cached(key)
        if session is None and self._needs_session:
            session = await self._open_session(key, token)
        response = await self._post(payload, self._headers(token, session))
        if _session_rejected(response, sent_session=session is not None and session.session_id is not None):
            # Refused before any interceptor or tool ran, so the retry cannot repeat a side effect.
            self._needs_session = True
            self._forget(key)
            session = await self._open_session(key, token)
            response = await self._post(payload, self._headers(token, session))
        if response.status_code != 200 or len(response.content) > _MAX_RESPONSE_BYTES:
            raise GatewayError(f"gateway returned status {response.status_code}")
        try:
            body = _reply_json(response)
            if "error" in body:
                raise GatewayError("gateway returned a JSON-RPC error")
            result = body["result"]
            text = "\n".join(
                c["text"] for c in result.get("content", []) if isinstance(c, dict) and c.get("type") == "text"
            )
            return GatewayToolResult(text=text, is_error=bool(result.get("isError", False)))
        except GatewayError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError):
            raise GatewayError("gateway reply is malformed") from None


def _reply_json(response: httpx.Response) -> Any:
    """The JSON-RPC message of a reply: a JSON body, or a ``text/event-stream`` body with one ``data:`` event."""
    if response.headers.get("content-type", "").split(";")[0].strip().lower() != "text/event-stream":
        return response.json()
    events = [line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")]
    if len(events) != 1:
        raise GatewayError("gateway stream reply must hold exactly one event")
    return json.loads(events[0])


def _session_rejected(response: httpx.Response, sent_session: bool) -> bool:
    """True if the Gateway refused the request for its MCP session (missing, or ended)."""
    if response.status_code == 404 and sent_session:
        return True
    if response.status_code != 400 or len(response.content) > _MAX_RESPONSE_BYTES:
        return False
    try:
        error = response.json().get("error")
    except (ValueError, AttributeError):
        return False
    return (
        isinstance(error, dict)
        and error.get("code") == -32600
        and "mcp-session-id" in str(error.get("message", "")).lower()
    )
