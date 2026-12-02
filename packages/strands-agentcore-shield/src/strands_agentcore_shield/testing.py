"""Helpers for testing agents built on this SDK, offline.

Not imported by the runtime code. Needs the ``server`` and ``agents`` extras.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from typing import Any

import httpx
from strands.models import Model

from .a2a_server import current_obo_token, obo_token_var, request_state_var
from .gateway_client import GatewayClient

TEST_REGION = "us-east-1"
TEST_GATEWAY_URL = "https://gw-test123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"


@contextmanager
def request_scope(obo_token: str | None = "test-obo-token") -> Iterator[dict[str, Any]]:
    """Run code as if inside a Specialist request: set the OBO token and a fresh state dict."""
    state: dict[str, Any] = {}
    t_token = obo_token_var.set(obo_token)
    t_state = request_state_var.set(state)
    try:
        yield state
    finally:
        request_state_var.reset(t_state)
        obo_token_var.reset(t_token)


class OfflineModel(Model):
    """A Strands model that never calls a service. Any model call raises ``RuntimeError``.

    Pass it as ``model=`` in tests so that a mistake in a test cannot reach Bedrock.
    """

    def __init__(self) -> None:
        """Create the model."""
        self.config: dict[str, Any] = {"model_id": "offline"}

    def update_config(self, **model_config: Any) -> None:
        """Store configuration."""
        self.config.update(model_config)

    def get_config(self) -> Any:
        """Return configuration."""
        return self.config

    async def structured_output(self, output_model: Any, prompt: Any, system_prompt: Any = None, **kwargs: Any) -> Any:
        """Always raises."""
        raise RuntimeError("offline model")
        yield  # pragma: no cover - makes this an async generator

    async def stream(self, messages: Any, tool_specs: Any = None, system_prompt: Any = None, **kwargs: Any) -> Any:
        """Always raises."""
        raise RuntimeError("offline model")
        yield  # pragma: no cover - makes this an async generator


def gateway_reply(text: str, is_error: bool = False) -> httpx.Response:
    """Build a Gateway ``tools/call`` JSON-RPC reply."""
    return httpx.Response(
        200,
        json={"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}], "isError": is_error}},
    )


def mock_gateway(
    handler: Callable[[httpx.Request], httpx.Response],
    allowed_tools: Collection[str],
    region: str = TEST_REGION,
    url: str = TEST_GATEWAY_URL,
) -> GatewayClient:
    """Create a ``GatewayClient`` that sends requests to ``handler`` instead of the network."""
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return GatewayClient(url, region, current_obo_token, allowed_tools, http_client=client)
