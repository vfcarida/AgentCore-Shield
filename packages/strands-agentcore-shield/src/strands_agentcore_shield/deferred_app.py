"""Build the agent app on the first request instead of at process start.

AgentCore Runtime starts the container while it creates the runtime (and may snapshot it), before the operator
can write the runtime's SSM configuration: some values, such as the runtime's own invocation URL or the ARNs of
the specialists the Supervisor calls, only exist once the runtimes do. An agent that loaded its configuration at
start exited, and the runtime ended in CREATE_FAILED (first live apply, 2026-12).

``DeferredApp`` serves ``/ping`` at once and builds the real app the first time another request arrives. Until
the build succeeds every other request gets HTTP 503 and nothing is called: fail closed, no default
configuration. A failed build is retried on a later request, at most once per ``retry_seconds``. Once built, the
inner app's lifespan runs (startup now, shutdown when the server stops) and every request goes to it.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

from .runtime_support import PingState

LOG = logging.getLogger(__name__)

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

UNAVAILABLE = {"error": "unavailable", "message": "The agent is not configured yet."}


class DeferredApp:
    """ASGI app that answers ``/ping`` and builds ``build()`` on the first other request."""

    def __init__(
        self,
        build: Callable[[], ASGIApp],
        ping: PingState | None = None,
        retry_seconds: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """``build`` runs in a worker thread and may make network calls (SSM, KMS)."""
        self._build, self._ping, self._retry, self._clock = build, ping or PingState(), retry_seconds, clock
        self._app: ASGIApp | None = None
        self._lock = asyncio.Lock()
        self._next_try = 0.0
        self._lifespan_in: asyncio.Queue[Message] | None = None
        self._lifespan_task: asyncio.Task[None] | None = None

    @property
    def ready(self) -> bool:
        """True once the inner app is built and started."""
        return self._app is not None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._outer_lifespan(receive, send)
            return
        if self._app is not None:
            await self._app(scope, receive, send)
            return
        if scope["type"] == "http" and scope.get("path") == "/ping":
            await _json(send, 200, self._ping.snapshot())
            return
        app = await self._ensure()
        if app is None:
            if scope["type"] == "http":
                await _json(send, 503, UNAVAILABLE)
            return
        await app(scope, receive, send)

    async def _ensure(self) -> ASGIApp | None:
        async with self._lock:
            if self._app is not None:
                return self._app
            now = self._clock()
            if now < self._next_try:
                return None
            self._next_try = now + self._retry
            try:
                app = await asyncio.to_thread(self._build)
                await self._start(app)
            except Exception as exc:  # noqa: BLE001 - fail closed: the type is logged, the request gets 503
                LOG.error("agent build failed", extra={"event": "deferred_build_failed", "error_type": type(exc).__name__})
                return None
            self._app = app
            LOG.info("agent built", extra={"event": "deferred_build_done"})
            return app

    async def _start(self, app: ASGIApp) -> None:
        """Run the inner app's lifespan startup. An app without lifespan support is accepted as it is."""
        inbox: asyncio.Queue[Message] = asyncio.Queue()
        outbox: asyncio.Queue[Message] = asyncio.Queue()

        async def run() -> None:
            try:
                await app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, inbox.get, outbox.put)
            except Exception:  # noqa: BLE001 - an app without lifespan raises; that is not a failed start
                await outbox.put({"type": "lifespan.unsupported"})

        task = asyncio.create_task(run())
        await inbox.put({"type": "lifespan.startup"})
        reply = await outbox.get()
        if reply["type"] == "lifespan.startup.failed":
            task.cancel()
            raise RuntimeError("inner app startup failed")
        if reply["type"] == "lifespan.startup.complete":
            self._lifespan_in, self._lifespan_task = inbox, task

    async def _outer_lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                if self._lifespan_in is not None and self._lifespan_task is not None:
                    await self._lifespan_in.put({"type": "lifespan.shutdown"})
                    try:
                        await asyncio.wait_for(self._lifespan_task, timeout=30)
                    except Exception as exc:  # noqa: BLE001 - shutdown must finish
                        LOG.warning("inner app shutdown did not complete", extra={"error_type": type(exc).__name__})
                await send({"type": "lifespan.shutdown.complete"})
                return


async def _json(send: Send, status: int, body: dict[str, Any]) -> None:
    data = json.dumps(body, separators=(",", ":")).encode()
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())]})
    await send({"type": "http.response.body", "body": data})
