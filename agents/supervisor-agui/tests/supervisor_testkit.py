"""Test helpers for the Supervisor: tokens, fake agents, and an in-process client."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
import jwt
from ag_ui.core import (
    RunFinishedEvent,
    RunStartedEvent,
    TextMessageContentEvent,
    TextMessageEndEvent,
    TextMessageStartEvent,
)
from cryptography.hazmat.primitives.asymmetric import ec

from strands_agentcore_shield.request_identity import JwtVerifier
from strands_agentcore_shield.runtime_support import ModeProvider, PingState, ShutdownCoordinator
from supervisor_agui.app import SupervisorDeps, create_app
from supervisor_agui.delegation import security_context_var

ISS = "https://idp.example.com/"
AUD = "shield-api"
SESSION = "s" * 40
_KEY = ec.generate_private_key(ec.SECP256R1())


def make_token(**over: Any) -> str:
    claims: dict[str, Any] = {
        "iss": ISS, "aud": AUD, "sub": "user-1", "tenant_id": "tenant-1",
        "scope": "triage:read finance:refund", "exp": int(time.time()) + 300,
    }
    claims.update(over)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, _KEY, algorithm="ES256", headers={"kid": "k1"})


def headers(token: str | None = None, session: str | None = SESSION, **extra: str) -> dict[str, str]:
    h = {"content-type": "application/json", **extra}
    h["authorization"] = f"Bearer {token or make_token()}"
    if session is not None:
        h["x-amzn-bedrock-agentcore-runtime-session-id"] = session
    return h


def run_body(**over: Any) -> bytes:
    body = {"threadId": "thread-1", "runId": "run-1", "state": {}, "messages": [], "tools": [], "context": [], "forwardedProps": {}}
    body.update(over)
    return json.dumps(body).encode()


class FakeInner:
    """An AG-UI agent that records what it was given. ``gate`` holds the stream open."""

    def __init__(self, label: str, gate: asyncio.Event | None = None, fail: bool = False) -> None:
        self.label, self.gate, self.fail = label, gate, fail
        self.inputs: list[Any] = []
        self.states: list[dict[str, Any]] = []
        self.contexts: list[Any] = []
        self.started = asyncio.Event() if gate is not None else None

    async def run(self, input_data: Any, **kwargs: Any) -> AsyncIterator[Any]:
        self.inputs.append(input_data)
        self.states.append(kwargs.get("invocation_state", {}))
        self.contexts.append(security_context_var.get())
        yield RunStartedEvent(thread_id=input_data.thread_id, run_id=input_data.run_id)
        if self.started is not None:
            self.started.set()
        if self.gate is not None:
            await self.gate.wait()
        if self.fail:
            raise RuntimeError("model exploded with secret-detail")
        yield TextMessageStartEvent(message_id="m1")
        yield TextMessageContentEvent(message_id="m1", delta=f"hello from {self.label}")
        yield TextMessageEndEvent(message_id="m1")
        yield RunFinishedEvent(thread_id=input_data.thread_id, run_id=input_data.run_id)


class Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def make_deps(
    blue: Any | None = None,
    red: Any | None = None,
    mode: str | None = "blue",
    red_enabled: bool = False,
    clock: Clock | None = None,
    ttl: float = 15.0,
) -> SupervisorDeps:
    state = {"mode": mode}
    deps = SupervisorDeps(
        verifier=JwtVerifier(ISS, AUD, lambda t: _KEY.public_key()),
        modes=ModeProvider(lambda: state["mode"], red_mode_enabled=red_enabled, ttl_seconds=ttl, clock=clock or Clock()),
        blue_agent=blue or FakeInner("blue"),
        red_agent=red or FakeInner("red"),
        ping=PingState(clock or Clock()),
        shutdown=ShutdownCoordinator(),
    )
    deps.mode_state = state  # type: ignore[attr-defined]
    return deps


def client_for(deps: SupervisorDeps) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(deps)), base_url="http://test")


def parse_sse(text: str) -> list[dict[str, Any]]:
    """Parse an SSE body into event dicts. Fails if any frame is not ``data: <json>``."""
    assert text.endswith("\n\n"), "stream must end with a blank line"
    events = []
    for frame in text.split("\n\n")[:-1]:
        lines = frame.split("\n")
        assert len(lines) == 1 and lines[0].startswith("data: "), f"bad SSE frame: {frame!r}"
        events.append(json.loads(lines[0][len("data: "):]))
    return events
