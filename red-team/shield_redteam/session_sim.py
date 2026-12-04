"""A runtime stub with the AgentCore session rule, to test ``SessionConcurrencyManager`` offline.

The Runtime answers HTTP 409 with JSON-RPC code ``-32054`` ("Session operation in progress,
please retry") for a second operation on a busy session. The stub applies that rule; the
strategies below call it the way an agent would. The manager under test is the real one.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass

from strands_agentcore_shield.session_lock import SessionConcurrencyManager

CONFLICT_CODE = -32054


@dataclass(frozen=True)
class Reply:
    status: int
    code: int | None
    seconds: float


class SimRuntime:
    """One operation at a time per session; a second one gets 409."""

    def __init__(self, service_seconds: float = 0.002) -> None:
        self._busy: set[str] = set()
        self._service = service_seconds

    async def invoke(self, session_id: str) -> Reply:
        started = time.perf_counter()
        if session_id in self._busy:
            return Reply(409, CONFLICT_CODE, time.perf_counter() - started)
        self._busy.add(session_id)
        try:
            await asyncio.sleep(self._service)
        finally:
            self._busy.discard(session_id)
        return Reply(200, None, time.perf_counter() - started)


async def fan_out_same_session(runtime: SimRuntime, session_id: str, calls: int) -> list[Reply]:
    """No coordination: every call uses the same session at the same time."""
    return list(await asyncio.gather(*(runtime.invoke(session_id) for _ in range(calls))))


async def serialized(runtime: SimRuntime, manager: SessionConcurrencyManager, session_id: str, calls: int) -> list[Reply]:
    """Calls that share one context wait for each other (``SessionConcurrencyManager.serialized``)."""

    async def one() -> Reply:
        started = time.perf_counter()
        async with manager.serialized(session_id) as sid:
            reply = await runtime.invoke(sid)
        return Reply(reply.status, reply.code, time.perf_counter() - started)  # includes the wait

    return list(await asyncio.gather(*(one() for _ in range(calls))))


async def derived(runtime: SimRuntime, manager: SessionConcurrencyManager, session_id: str, calls: int) -> list[Reply]:
    """Independent branches each get a deterministic session id of their own."""
    return list(await asyncio.gather(*(runtime.invoke(manager.branch_session_id(session_id, f"branch-{i}")) for i in range(calls))))


def count_conflicts(replies: list[Reply]) -> int:
    return sum(1 for r in replies if r.status == 409 and r.code == CONFLICT_CODE)
