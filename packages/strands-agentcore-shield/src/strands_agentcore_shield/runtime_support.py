"""Runtime support shared by every AgentCore Shield agent container.

* ``PingState``: the ``/ping`` payload. Reading it never changes it.
* ``ShutdownCoordinator`` and ``ShieldServer``: graceful ``SIGTERM`` handling.
* ``load_ssm_config``: configuration from SSM Parameter Store, so the environment stays
  well under the Runtime v2 4 KB limit.
* ``ModeProvider``: the Red or Blue Mode flag, read only from server-side state.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import signal
import threading
import time
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
from types import FrameType
from typing import Any

from .errors import SecurityConfigurationError

BOOTSTRAP_ENV_VARS = ("SHIELD_SSM_PREFIX", "AWS_REGION")


class JsonFormatter(logging.Formatter):
    """One JSON object per log line. Only fixed fields and ``extra`` identifiers are emitted."""

    _EXTRA = (
        "request_id", "error_type", "agent", "event", "decision", "score", "tool", "tenant_id",
        "actor_id", "content_sha256", "reason", "redactions", "expected_hash", "actual_hash",
    )

    def format(self, record: logging.LogRecord) -> str:
        """Format ``record`` as JSON without the message arguments' values from user input."""
        data: dict[str, Any] = {
            "ts": round(record.created, 3),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in self._EXTRA:
            if hasattr(record, key):
                data[key] = getattr(record, key)
        return json.dumps(data, separators=(",", ":"))


def configure_json_logging(level: int = logging.INFO) -> None:
    """Send all logs to stderr as JSON lines."""
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
STATUS_HEALTHY = "Healthy"
STATUS_BUSY = "HealthyBusy"


class PingState:
    """State behind ``GET /ping``.

    ``time_of_last_update`` changes only when the status flips between ``Healthy`` and
    ``HealthyBusy``. A ping never changes it. If pings refreshed it, the Runtime would
    never see the container as idle.
    """

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        """Create the state. ``clock`` returns epoch seconds."""
        self._clock = clock
        self._lock = threading.Lock()
        self._active = 0
        self._updated = int(clock())

    @contextmanager
    def track(self) -> Iterator[None]:
        """Mark one invocation as in progress for the duration of the ``with`` block."""
        with self._lock:
            self._active += 1
            if self._active == 1:
                self._updated = int(self._clock())
        try:
            yield
        finally:
            with self._lock:
                self._active -= 1
                if self._active == 0:
                    self._updated = int(self._clock())

    def snapshot(self) -> dict[str, Any]:
        """Return the ping payload. This is a pure read."""
        with self._lock:
            status = STATUS_BUSY if self._active > 0 else STATUS_HEALTHY
            return {"status": status, "time_of_last_update": self._updated}


class ShutdownCoordinator:
    """Track shutdown state and run cleanup callbacks once."""

    def __init__(self) -> None:
        """Create a coordinator that is not draining."""
        self._draining = threading.Event()
        self._callbacks: list[Callable[[], Any]] = []
        self._ran = False

    @property
    def draining(self) -> bool:
        """True after shutdown was requested."""
        return self._draining.is_set()

    def request_shutdown(self) -> None:
        """Stop accepting new invocations."""
        self._draining.set()

    def add_callback(self, callback: Callable[[], Any]) -> None:
        """Register a sync or async cleanup callback."""
        self._callbacks.append(callback)

    async def run_callbacks(self) -> None:
        """Run the callbacks once, in reverse order. A failing callback does not stop the rest."""
        if self._ran:
            return
        self._ran = True
        self.request_shutdown()
        for callback in reversed(self._callbacks):
            try:
                result = callback()
                if inspect.isawaitable(result):
                    await result
            except Exception:  # noqa: BLE001, S112 - cleanup must not block the exit
                continue

    def install_signal_handlers(self, signals: tuple[signal.Signals, ...] = (signal.SIGTERM,)) -> None:
        """Mark the coordinator as draining on ``signals`` and call the previous handler."""
        for sig in signals:
            previous = signal.getsignal(sig)

            def handler(signum: int, frame: FrameType | None, _prev: Any = previous) -> None:
                self.request_shutdown()
                if callable(_prev):
                    _prev(signum, frame)

            signal.signal(sig, handler)


def create_server(app: Any, host: str, port: int, coordinator: ShutdownCoordinator, grace_seconds: int = 25) -> Any:
    """Create a uvicorn server that marks ``coordinator`` as draining on SIGTERM or SIGINT.

    uvicorn then stops accepting connections and waits up to ``grace_seconds`` for
    in-flight requests. The app lifespan runs the cleanup callbacks afterwards.
    """
    import uvicorn

    class ShieldServer(uvicorn.Server):
        def handle_exit(self, sig: int, frame: FrameType | None) -> None:
            coordinator.request_shutdown()
            super().handle_exit(sig, frame)

    config = uvicorn.Config(
        app,
        host=host,
        port=port,
        timeout_graceful_shutdown=grace_seconds,
        log_config=None,
        server_header=False,
    )
    return ShieldServer(config)


@dataclass(frozen=True)
class Bootstrap:
    """The only values read from the process environment."""

    ssm_prefix: str
    region: str


def bootstrap_from_env(environ: Mapping[str, str] | None = None) -> Bootstrap:
    """Read the bootstrap variables. Raises ``SecurityConfigurationError`` if either is missing."""
    env = os.environ if environ is None else environ
    prefix = env.get("SHIELD_SSM_PREFIX", "").strip()
    region = (env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION") or "").strip()
    if not prefix.startswith("/") or not region:
        raise SecurityConfigurationError("SHIELD_SSM_PREFIX (starting with '/') and AWS_REGION are required")
    return Bootstrap(ssm_prefix=prefix.rstrip("/"), region=region)


def load_ssm_config(
    ssm_client: Any,
    prefix: str,
    required: Collection[str],
    optional: Collection[str] = (),
) -> dict[str, str]:
    """Load ``<prefix>/<name>`` parameters from SSM and return the named keys only.

    Raises:
        SecurityConfigurationError: If any required parameter is missing or empty.
    """
    wanted = set(required) | set(optional)
    base = prefix.rstrip("/") + "/"
    values: dict[str, str] = {}
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Path": base.rstrip("/"), "Recursive": False, "WithDecryption": True}
        if token:
            kwargs["NextToken"] = token
        page = ssm_client.get_parameters_by_path(**kwargs)
        for param in page.get("Parameters", []):
            name = param["Name"]
            if name.startswith(base) and "/" not in name[len(base):] and name[len(base):] in wanted:
                values[name[len(base):]] = param["Value"]
        token = page.get("NextToken")
        if not token:
            break
    missing = sorted(k for k in required if not values.get(k, "").strip())
    if missing:
        raise SecurityConfigurationError(f"missing required SSM parameters: {', '.join(missing)}")
    return values


class ShieldMode(StrEnum):
    """Red Mode is the unprotected baseline. Blue Mode enforces Shield."""

    RED = "red"
    BLUE = "blue"


class ModeProvider:
    """Resolve the mode from server-side state only.

    The result is Blue unless the fetched value is exactly ``red`` and Red Mode is enabled
    in the deployment. Any error gives Blue. Nothing from a request is an input.
    """

    def __init__(
        self,
        fetch: Callable[[], str | None],
        red_mode_enabled: bool = False,
        ttl_seconds: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create the provider. ``fetch`` returns the raw mode parameter value."""
        self._fetch = fetch
        self._red_enabled = red_mode_enabled
        self._ttl = ttl_seconds
        self._clock = clock
        self._cached: ShieldMode | None = None
        self._expires = 0.0

    def _resolve(self) -> ShieldMode:
        try:
            raw = self._fetch()
        except Exception:  # noqa: BLE001 - unreadable state means Blue
            return ShieldMode.BLUE
        if self._red_enabled and raw == ShieldMode.RED.value:
            return ShieldMode.RED
        return ShieldMode.BLUE

    def current(self) -> ShieldMode:
        """Return the mode, refreshing the cache when it has expired."""
        now = self._clock()
        if self._cached is None or now >= self._expires:
            self._cached = self._resolve()
            self._expires = now + self._ttl
        return self._cached

    async def acurrent(self) -> ShieldMode:
        """Async variant that runs the fetch in a worker thread."""
        now = self._clock()
        if self._cached is not None and now < self._expires:
            return self._cached
        return await asyncio.to_thread(self.current)
