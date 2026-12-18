"""Build a Specialist A2A server that serves a JWS-signed Agent Card.

Needs the ``server`` and ``agents`` extras.

Request flow through the middleware: refuse with 503 while draining, skip accounting for
``/ping`` and the card route, copy the on-behalf-of header into a context variable, create
the per-request state dict, and track the request in ``PingState``.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, nullcontext
from contextvars import ContextVar
from typing import Any

from a2a.types import AgentCard, AgentSkill
from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send
from strands.agent.agent import Agent
from strands.multiagent.a2a import A2AServer

from .a2a_card_jws import JWSAgentCardSigner
from .request_identity import SESSION_HEADER
from .runtime_support import PingState, ShutdownCoordinator
from .trace_context import is_valid_session_id, session_scope

CARD_PATH = "/.well-known/agent-card.json"
OBO_HEADER = "x-amzn-bedrock-agentcore-runtime-custom-shield-obo-token"
_MAX_OBO_TOKEN = 8192

obo_token_var: ContextVar[str | None] = ContextVar("shield_obo_token", default=None)
request_state_var: ContextVar[dict[str, Any] | None] = ContextVar("shield_request_state", default=None)


def current_obo_token() -> str | None:
    """Return the on-behalf-of token of the current inbound request, if any."""
    return obo_token_var.get()


def request_state() -> dict[str, Any]:
    """Return the mutable per-request state dict. Raises if called outside a request."""
    state = request_state_var.get()
    if state is None:
        raise RuntimeError("no request state: called outside a request")
    return state


class RequestContextMiddleware:
    """Pure ASGI middleware, so context variables reach the handler tasks."""

    def __init__(self, app: ASGIApp, ping: PingState, shutdown: ShutdownCoordinator) -> None:
        """Wrap ``app``."""
        self.app = app
        self._ping = ping
        self._shutdown = shutdown

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI call."""
        if scope["type"] != "http" or scope["path"] in ("/ping", CARD_PATH):
            await self.app(scope, receive, send)
            return
        if self._shutdown.draining:
            await _plain(send, 503, b"shutting down")
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        raw = headers.get(OBO_HEADER, "")
        token = raw.strip() if len(raw) <= _MAX_OBO_TOKEN else ""
        t1 = obo_token_var.set(token or None)
        t2 = request_state_var.set({})
        try:
            with self._ping.track(), _trace_scope(headers):
                await self.app(scope, receive, send)
        finally:
            request_state_var.reset(t2)
            obo_token_var.reset(t1)


def _trace_scope(headers: dict[str, str]) -> Any:
    """Continue the caller's trace and label it with the Runtime session ID, if one is valid."""
    session = headers.get(SESSION_HEADER, "")
    if not is_valid_session_id(session):
        return nullcontext()
    return session_scope(session, headers)


async def _plain(send: Send, status: int, body: bytes) -> None:
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


def build_specialist_app(
    *,
    agent: Agent,
    public_url: str,
    version: str,
    skills: list[AgentSkill],
    signer: JWSAgentCardSigner,
    ping: PingState,
    shutdown: ShutdownCoordinator,
    on_shutdown: list[Callable[[], Awaitable[None] | None]] | None = None,
    port: int = 9000,
) -> FastAPI:
    """Create the Specialist ASGI app.

    The Agent Card is built by Strands, signed with ``signer``, checked to parse as an
    ``AgentCard``, and served at ``/.well-known/agent-card.json``. ``GET /ping`` returns the
    ``PingState`` snapshot.
    """
    for cb in on_shutdown or []:
        shutdown.add_callback(cb)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await shutdown.run_callbacks()

    server = A2AServer(
        agent,
        # The AgentCore Runtime reaches the container on all interfaces.
        host="0.0.0.0",  # nosec B104
        port=port,
        http_url=public_url,
        serve_at_root=True,
        version=version,
        skills=skills,
    )
    app = server.to_fastapi_app(
        app_kwargs={"telemetry": {"auto_configure": False}, "lifespan": lifespan}
    )

    unsigned = server.public_agent_card.model_dump(mode="json", by_alias=True, exclude_none=True)
    signed = signer.sign(unsigned)
    AgentCard.model_validate(signed)  # fail at startup if the signed card does not parse
    body = json.dumps(signed, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    app.router.routes[:] = [r for r in app.router.routes if getattr(r, "path", None) != CARD_PATH]

    @app.get(CARD_PATH, include_in_schema=False)
    async def agent_card() -> Response:
        return Response(content=body, media_type="application/json")

    @app.get("/ping", include_in_schema=False)
    async def ping_route() -> JSONResponse:
        return JSONResponse(ping.snapshot())

    app.add_middleware(RequestContextMiddleware, ping=ping, shutdown=shutdown)
    return app
