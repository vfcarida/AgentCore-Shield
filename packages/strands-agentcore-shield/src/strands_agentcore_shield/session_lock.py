"""Session concurrency control for AgentCore Runtime.

The Runtime rejects a second operation on a busy session with HTTP 409 and JSON-RPC
code ``-32054`` ("Session operation in progress, please retry"). Two tools avoid it:

* ``serialized``: calls that must share one session context wait for each other.
* ``derive_session_id``: independent parallel branches get their own deterministic session.
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

SESSION_PREFIX = "shield-sess-"
MIN_SESSION_ID_LENGTH = 33
_VALID_SESSION_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{32,255}")


def derive_session_id(parent: str, branch: str = "", namespace: str = "") -> str:
    """Derive a deterministic session ID of at least 33 characters.

    Inputs are length-prefixed before hashing, so ``("a", "bc")`` and ``("ab", "c")``
    produce different IDs. The result has the form ``shield-sess-<64 hex characters>``.
    """
    digest = hashlib.sha256()
    for part in (namespace, parent, branch):
        data = part.encode("utf-8")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return SESSION_PREFIX + digest.hexdigest()


def normalize_session_id(raw: str) -> str:
    """Return ``raw`` if it is a valid Runtime session ID, else derive one from it."""
    if _VALID_SESSION_ID.fullmatch(raw):
        return raw
    return derive_session_id(raw, "normalized")


class SessionConcurrencyManager:
    """Serialize shared-context calls per session and derive IDs for parallel branches.

    One instance per event loop. Locks are created on demand and freed when the last
    waiter leaves. Serialization is per process; multiple replicas need derived
    per-branch IDs instead.
    """

    def __init__(self, namespace: str = "") -> None:
        """Create a manager. ``namespace`` (for example a tenant) is mixed into derived IDs."""
        self._namespace = namespace
        self._locks: dict[str, tuple[asyncio.Lock, list[int]]] = {}

    def branch_session_id(self, parent: str, branch: str) -> str:
        """Return the deterministic session ID for an independent parallel branch."""
        return derive_session_id(parent, branch, self._namespace)

    def session_id(self, raw: str) -> str:
        """Return a Runtime-valid session ID for ``raw``."""
        return normalize_session_id(raw)

    @property
    def active_sessions(self) -> int:
        """Number of sessions that currently hold or wait for a lock."""
        return len(self._locks)

    @asynccontextmanager
    async def serialized(self, session_id: str) -> AsyncIterator[str]:
        """Hold the lock for ``session_id`` for the duration of the ``async with`` block.

        Yields the normalized session ID to use in the Runtime header.
        """
        sid = normalize_session_id(session_id)
        entry = self._locks.get(sid)
        if entry is None:
            entry = (asyncio.Lock(), [0])
            self._locks[sid] = entry
        lock, refs = entry
        refs[0] += 1
        try:
            async with lock:
                yield sid
        finally:
            refs[0] -= 1
            if refs[0] == 0:
                self._locks.pop(sid, None)
