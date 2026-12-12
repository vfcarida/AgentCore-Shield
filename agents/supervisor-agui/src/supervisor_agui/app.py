"""Supervisor FastAPI app: AG-UI 1.0 over SSE on ``POST /invocations``, plus ``GET /ping``.

Order of checks for an invocation: draining, bearer token, session header, body. The mode
is read from server-side state once per request. The verified security context goes into
``forwardedProps.shield`` (non-secret fields) and into the request-scoped invocation state
(with the bearer token for on-behalf-of exchange).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from contextvars import Token
from dataclasses import dataclass, field
from typing import Any, Protocol

from ag_ui.core import Event, RunAgentInput, RunErrorEvent
from ag_ui.encoder import EventEncoder
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import TypeAdapter, ValidationError
from strands_agentcore_shield.errors import AuthenticationError
from strands_agentcore_shield.request_identity import (
    SESSION_HEADER,
    SecurityContext,
    VerifiedClaims,
    bearer_from_header,
    validate_session_id,
)
from strands_agentcore_shield.runtime_support import (
    ModeProvider,
    PingState,
    ShieldMode,
    ShutdownCoordinator,
)
from strands_agentcore_shield.trace_context import PROPAGATED_HEADERS, session_scope

from .delegation import security_context_var
from .verified_data import begin_request

LOG = logging.getLogger("supervisor_agui")
MAX_BODY_BYTES = 2_000_000
_EVENT = TypeAdapter(Event)
RESERVED_PROP_PREFIX = "shield"
RESERVED_PROP_NAMES = frozenset({"mode"})  # a client-sent mode is dropped so nothing downstream can misread it


class Verifier(Protocol):
    """Verifies a bearer token."""

    async def averify(self, token: str) -> VerifiedClaims:
        """Return verified claims or raise ``AuthenticationError``."""
        ...


class InnerAgent(Protocol):
    """An AG-UI agent."""

    def run(self, input_data: Any, **kwargs: Any) -> AsyncIterator[Any]:
        """Yield AG-UI events."""
        ...


@dataclass
class SupervisorDeps:
    """Everything the app needs. Tests pass fakes."""

    verifier: Verifier
    modes: ModeProvider
    blue_agent: InnerAgent
    red_agent: InnerAgent
    ping: PingState = field(default_factory=PingState)
    shutdown: ShutdownCoordinator = field(default_factory=ShutdownCoordinator)
    on_shutdown: list[Callable[[], Awaitable[None] | None]] = field(default_factory=list)


def merge_forwarded_props(client_props: Any, ctx: SecurityContext) -> dict[str, Any]:
    """Return ``client_props`` without any ``shield*`` key, plus the verified context.

    Client-supplied values for reserved keys never survive, whatever their case.
    """
    kept = {}
    if isinstance(client_props, dict):
        kept = {
            k: v
            for k, v in client_props.items()
            if not str(k).lower().startswith(RESERVED_PROP_PREFIX) and str(k).lower() not in RESERVED_PROP_NAMES
        }
    kept[RESERVED_PROP_PREFIX] = ctx.public_dict()
    return kept


def _error(status: int, message: str, headers: dict[str, str] | None = None) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status, headers=headers)


def _encode(encoder: EventEncoder, event: Any) -> str:
    """Encode an AG-UI event. Dict events are validated as AG-UI events first."""
    if isinstance(event, dict):
        event = _EVENT.validate_python(event)
    return encoder.encode(event)


def create_app(deps: SupervisorDeps) -> FastAPI:
    """Create the Supervisor app."""

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        for cb in deps.on_shutdown:
            deps.shutdown.add_callback(cb)
        try:
            yield
        finally:
            await deps.shutdown.run_callbacks()

    app = FastAPI(telemetry={"auto_configure": False}, lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.get("/ping")
    async def ping() -> dict[str, Any]:
        return deps.ping.snapshot()

    @app.post("/invocations")
    async def invocations(request: Request) -> Any:
        if deps.shutdown.draining:
            return _error(503, "shutting down")
        try:
            token = bearer_from_header(request.headers.get("authorization"))
            claims = await deps.verifier.averify(token)
        except AuthenticationError:
            return _error(401, "unauthorized", {"WWW-Authenticate": "Bearer"})
        try:
            session_id = validate_session_id(request.headers.get(SESSION_HEADER))
        except ValueError:
            return _error(400, "invalid session id")
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return _error(413, "request too large")
        try:
            run_input = RunAgentInput.model_validate_json(raw)
        except ValidationError:
            return _error(422, "invalid request")

        mode = await deps.modes.acurrent()  # fixed for this request
        ctx = SecurityContext(
            subject=claims.subject,
            tenant_id=claims.tenant_id,
            scopes=claims.scopes,
            session_id=session_id,
            mode=mode.value,
            request_id=uuid.uuid4().hex,
            bearer_token=token,
        )
        run_input = run_input.model_copy(
            update={"forwarded_props": merge_forwarded_props(run_input.forwarded_props, ctx)}
        )
        agent = deps.red_agent if mode is ShieldMode.RED else deps.blue_agent
        invocation_state = {"shield": ctx.public_dict(), "shield_bearer_token": token}
        encoder = EventEncoder()

        inbound_trace = {k: v for k, v in request.headers.items() if k.lower() in PROPAGATED_HEADERS}

        async def stream() -> AsyncIterator[str]:
            reset_token = _set_context(ctx)
            begin_request()
            try:
                with deps.ping.track(), session_scope(session_id, inbound_trace):
                    try:
                        async for event in agent.run(run_input, invocation_state=invocation_state):
                            yield _encode(encoder, event)
                    except Exception as exc:  # noqa: BLE001 - fail closed with a generic message
                        LOG.error("run failed", extra={"request_id": ctx.request_id, "error_type": type(exc).__name__})
                        yield encoder.encode(RunErrorEvent(message="The request could not be completed.", code="agent_error"))
            finally:
                _reset_context(reset_token)

        return StreamingResponse(
            stream(),
            media_type=encoder.get_content_type(),
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return app


def _set_context(ctx: SecurityContext) -> Token[SecurityContext | None]:
    return security_context_var.set(ctx)


def _reset_context(token: Token[SecurityContext | None]) -> None:
    try:
        security_context_var.reset(token)
    except ValueError:  # generator closed from another context; the per-request task ends anyway
        pass

