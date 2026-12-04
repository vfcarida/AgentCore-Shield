"""Session-concurrency strategies against HTTP 409 / JSON-RPC -32054, and live cold-start sampling."""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from shield_redteam.session_sim import (
    CONFLICT_CODE,
    Reply,
    SimRuntime,
    count_conflicts,
    derived,
    fan_out_same_session,
    serialized,
)
from strands_agentcore_shield.session_lock import SessionConcurrencyManager

from .common import percentile

STRATEGIES = ("naive_fan_out", "serialized", "derived_branches")
MUST_BE_CONFLICT_FREE = ("serialized", "derived_branches")


@dataclass
class StrategyResult:
    name: str
    calls: int
    ok: int
    conflicts: int
    other_errors: int
    p50_ms: float | None
    p95_ms: float | None
    p99_ms: float | None


def summarize(name: str, replies: list[Reply]) -> StrategyResult:
    conflicts = count_conflicts(replies)
    ok = sum(1 for r in replies if r.status == 200)
    ms = [r.seconds * 1000.0 for r in replies if r.status == 200]
    return StrategyResult(name, len(replies), ok, conflicts, len(replies) - ok - conflicts,
                          percentile(ms, 50), percentile(ms, 95), percentile(ms, 99))


async def run_strategies(runtime: Any, sessions: int, fan_out: int, tag: str = "bench") -> dict[str, StrategyResult]:
    """Run each strategy over ``sessions`` independent sessions, each with ``fan_out`` simultaneous calls."""
    out: dict[str, list[Reply]] = {name: [] for name in STRATEGIES}
    for s in range(sessions):
        sid = f"{tag}-session-{s:04d}-" + "x" * 24  # 33+ characters, as the Runtime requires
        manager = SessionConcurrencyManager(namespace=f"{tag}-tenant")
        out["naive_fan_out"] += await fan_out_same_session(runtime, sid, fan_out)
        out["serialized"] += await serialized(runtime, manager, sid + "-ser", fan_out)
        out["derived_branches"] += await derived(runtime, manager, sid + "-der", fan_out)
    return {name: summarize(name, replies) for name, replies in out.items()}


def check(results: dict[str, StrategyResult]) -> list[str]:
    """Return failures: the lock and derived ids must never see a 409, and the naive run must (or the test proves nothing)."""
    problems = [f"{n} saw {results[n].conflicts} HTTP 409 {CONFLICT_CODE} conflicts" for n in MUST_BE_CONFLICT_FREE if results[n].conflicts]
    problems += [f"{n} had {results[n].other_errors} non-409 errors" for n in STRATEGIES if results[n].other_errors]
    if results["naive_fan_out"].calls > 1 and not results["naive_fan_out"].conflicts:
        problems.append("naive fan-out produced no 409, so the runtime did not enforce the session rule and the comparison is void")
    return problems


# ---- live ---------------------------------------------------------------------------------------

class LiveRuntime:
    """Wraps a boto3 ``bedrock-agentcore`` client with the same ``invoke`` coroutine as ``SimRuntime``."""

    def __init__(self, client: Any, arn: str, payload: dict[str, Any] | None = None) -> None:
        self._client, self._arn = client, arn
        self._payload = json.dumps(payload or {"prompt": "ping"}).encode()

    def _call(self, session_id: str) -> Reply:
        started = time.perf_counter()
        try:
            response = self._client.invoke_agent_runtime(agentRuntimeArn=self._arn, runtimeSessionId=session_id, payload=self._payload)
            body = response.get("response")
            if body is not None and hasattr(body, "read"):
                body.read()
            return Reply(200, None, time.perf_counter() - started)
        except Exception as exc:  # noqa: BLE001 - classify by HTTP status, never swallow silently
            meta = getattr(exc, "response", {}) or {}
            status = int(meta.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) or 0) or 599
            code = CONFLICT_CODE if status == 409 and str(CONFLICT_CODE) in str(exc) else None
            return Reply(status, code, time.perf_counter() - started)

    async def invoke(self, session_id: str) -> Reply:
        return await asyncio.to_thread(self._call, session_id)


def cold_start_samples(runtimes: dict[str, LiveRuntime], samples: int, now: Callable[[], float] = time.perf_counter) -> dict[str, list[float]]:
    """Time the first call on a brand-new session id for each runtime, alternating between them.

    Assumption: AgentCore starts a new microVM for a new session id, so the first call includes cold start.
    """
    out: dict[str, list[float]] = {name: [] for name in runtimes}
    for _ in range(samples):
        for name, rt in runtimes.items():
            reply = rt._call("cold-" + uuid.uuid4().hex)
            if reply.status != 200:
                raise RuntimeError(f"cold start sample on {name} failed with HTTP {reply.status}")
            out[name].append(reply.seconds * 1000.0)
    return out


def latency_stats(values: list[float]) -> dict[str, float | int | None]:
    return {"n": len(values), "p50_ms": percentile(values, 50), "p95_ms": percentile(values, 95), "p99_ms": percentile(values, 99),
            "min_ms": min(values) if values else None, "max_ms": max(values) if values else None}


def default_sim(service_seconds: float = 0.002) -> SimRuntime:
    return SimRuntime(service_seconds)
