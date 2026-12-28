"""Client for AgentCore Gateway MCP tools.

Agents reach tools only through the Gateway. This client checks the Gateway URL at
construction, allows only named tools, needs a bearer token for every call, and does not
follow redirects. Assumption to verify against a live Gateway: ``tools/call`` works
without a prior ``initialize`` and the reply is JSON.
"""

from __future__ import annotations

import itertools
import re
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
    ) -> None:
        """Create a client.

        Args:
            url: Gateway MCP URL (https, Gateway host for ``region``).
            region: AWS region of the Gateway.
            token_provider: Returns the bearer token for the current request, or None.
            allowed_tools: Tool names this agent may call (``<target>___<tool>``).
            http_client: Optional client, for tests. Redirects are never followed.
            timeout: Per-call timeout in seconds.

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

    @property
    def allowed_tools(self) -> frozenset[str]:
        """The tool names this client may call."""
        return self._allowed

    async def aclose(self) -> None:
        """Close the HTTP client if this object created it."""
        if self._owns_http:
            await self._http.aclose()

    @staticmethod
    def _headers(token: str) -> dict[str, str]:
        headers = {**outbound_headers(), "Authorization": f"Bearer {token}", "Accept": "application/json"}
        session = current_session_id()
        if session is not None and is_valid_session_id(session):
            headers[POLICY_SESSION_HEADER] = session
        return headers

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
        payload = {
            "jsonrpc": "2.0",
            "id": next(self._ids),
            "method": "tools/call",
            "params": {"name": name, "arguments": dict(arguments)},
        }
        try:
            response = await self._http.post(
                self._url,
                json=payload,
                headers=self._headers(token),
                follow_redirects=False,
            )
        except httpx.HTTPError:
            raise GatewayError("gateway request failed") from None
        if response.status_code != 200 or len(response.content) > _MAX_RESPONSE_BYTES:
            raise GatewayError(f"gateway returned status {response.status_code}")
        try:
            body = response.json()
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
