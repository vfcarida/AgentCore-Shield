"""Server-verified values for A2UI data binding.

Code running on the server (never the model) records values here. A surface refers to them
with ``{"@path": "/serverVerifiedDiff"}``. The adapter reads them when it emits the surface.
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import Any

_verified: ContextVar[dict[str, Any] | None] = ContextVar("shield_verified_data", default=None)


def begin_request() -> None:
    """Start an empty store for the current request."""
    _verified.set({})


def record_verified_value(path: str, value: Any) -> None:
    """Record a server-verified value for ``path``. Raises if no request is active."""
    store = _verified.get()
    if store is None:
        raise RuntimeError("no active request")
    store[path] = value


def server_data(surface_id: str) -> dict[str, Any]:
    """Return the verified values of the current request. Empty outside a request."""
    return dict(_verified.get() or {})
