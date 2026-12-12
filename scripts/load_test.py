#!/usr/bin/env python3
"""Send a steady stream of tool calls through your own AgentCore Gateway and report latency and errors.

Use it to give the SLO dashboard and alarms (docs/SLO.md) something to show, and to check the p99 target. It calls
one tool, at a fixed rate, for a fixed time, through ``GatewayClient``, so the same checks apply as for an agent:
the URL must be a Gateway host for the Region, only the tool you name is called, and redirects are not followed.

This sends real requests to a real Gateway, so it needs two things from you:

* ``--i-own-this-gateway``: you confirm that the Gateway is yours, in an account where traffic is fine.
* ``GATEWAY_TOKEN`` in the environment: a bearer token of a user that may call the tool. The token is never
  printed, logged or written to a file.

The rate is capped at 50 requests per second and the time at one hour. The tool should be a read tool of the demo data,
for example ``customer-db___query_customer``; do not point it at a tool that pays or writes.

Usage::

    GATEWAY_TOKEN=... load_test.py --url https://<id>.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp \\
        --region us-east-1 --tool customer-db___query_customer --arguments '{"customerId": "c-1001"}' \\
        --rps 5 --duration 600 --i-own-this-gateway

Exit code 0 when the error rate and p99 are within the limits, 1 when they are not, 2 when the arguments are wrong.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

import httpx
from strands_agentcore_shield.errors import GatewayError, SecurityConfigurationError
from strands_agentcore_shield.gateway_client import GatewayClient

MAX_RPS = 50.0
MAX_DURATION_SECONDS = 3600.0
TOKEN_ENV = "GATEWAY_TOKEN"


@dataclass
class Report:
    """What a run measured. Latencies are in milliseconds."""

    sent: int = 0
    ok: int = 0
    tool_errors: int = 0
    failures: int = 0
    latencies_ms: list[float] = field(default_factory=list)

    @property
    def error_rate_pct(self) -> float:
        """Failed calls (the Gateway refused or failed, or the tool reported an error) as a share of the calls sent."""
        return 0.0 if self.sent == 0 else 100.0 * (self.failures + self.tool_errors) / self.sent

    def percentile(self, q: float) -> float:
        """The q-th percentile (0 to 100) of the latencies by the nearest-rank method, or 0.0 with no data."""
        if not self.latencies_ms:
            return 0.0
        ordered = sorted(self.latencies_ms)
        rank = max(1, math.ceil(q / 100.0 * len(ordered)))
        return ordered[rank - 1]

    def summary(self) -> dict[str, Any]:
        """A plain dict for printing as JSON."""
        return {
            "sent": self.sent,
            "ok": self.ok,
            "tool_errors": self.tool_errors,
            "failures": self.failures,
            "error_rate_pct": round(self.error_rate_pct, 3),
            "latency_ms": {"p50": round(self.percentile(50), 1), "p95": round(self.percentile(95), 1), "p99": round(self.percentile(99), 1), "max": round(max(self.latencies_ms, default=0.0), 1)},
        }


async def run(
    client: GatewayClient,
    tool: str,
    arguments: dict[str, Any],
    rps: float,
    duration: float,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], Any] = asyncio.sleep,
) -> Report:
    """Call ``tool`` about ``rps`` times a second for ``duration`` seconds and wait for every call to finish.

    Calls are started on a fixed schedule and do not wait for earlier calls, so a slow Gateway shows up as latency and
    not as a lower rate.
    """
    report = Report()
    interval = 1.0 / rps
    total = max(1, int(duration * rps))
    started = clock()

    async def one() -> None:
        begun = clock()
        try:
            result = await client.call_tool(tool, arguments)
        except GatewayError:
            report.failures += 1
        else:
            if result.is_error:
                report.tool_errors += 1
            else:
                report.ok += 1
        report.latencies_ms.append((clock() - begun) * 1000.0)

    tasks = []
    for i in range(total):
        due = started + i * interval
        delay = due - clock()
        if delay > 0:
            await sleep(delay)
        report.sent += 1
        tasks.append(asyncio.create_task(one()))
    await asyncio.gather(*tasks)
    return report


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Read and check the arguments. Exits with code 2 when they are wrong."""
    parser = argparse.ArgumentParser(description="Send a steady stream of tool calls through your own AgentCore Gateway.")
    parser.add_argument("--url", required=True, help="Gateway MCP URL (https, a Gateway host for the Region)")
    parser.add_argument("--region", required=True, help="AWS Region of the Gateway")
    parser.add_argument("--tool", required=True, help="tool to call, as <target>___<tool>; use a read tool")
    parser.add_argument("--arguments", default="{}", help="the tool arguments as a JSON object")
    parser.add_argument("--rps", type=float, default=5.0, help=f"requests per second, at most {MAX_RPS:g}")
    parser.add_argument("--duration", type=float, default=60.0, help=f"seconds, at most {MAX_DURATION_SECONDS:g}")
    parser.add_argument("--max-p99-ms", type=float, default=1000.0, help="fail when the p99 is above this (the latency SLO)")
    parser.add_argument("--max-error-rate-pct", type=float, default=0.1, help="fail when more calls fail than this share (the error budget)")
    parser.add_argument("--i-own-this-gateway", action="store_true", help="confirm that the Gateway is yours and that traffic is fine there")
    args = parser.parse_args(argv)
    if not args.i_own_this_gateway:
        parser.error("this sends real requests: pass --i-own-this-gateway to confirm that the Gateway is yours")
    if not (0 < args.rps <= MAX_RPS):
        parser.error(f"--rps must be above 0 and at most {MAX_RPS:g}")
    if not (0 < args.duration <= MAX_DURATION_SECONDS):
        parser.error(f"--duration must be above 0 and at most {MAX_DURATION_SECONDS:g} seconds")
    try:
        parsed = json.loads(args.arguments)
    except ValueError:
        parser.error("--arguments must be valid JSON")
    if not isinstance(parsed, dict):
        parser.error("--arguments must be a JSON object")
    args.arguments = parsed
    return args


def main(argv: Sequence[str] | None = None, environ: dict[str, str] | None = None, transport: httpx.AsyncBaseTransport | None = None) -> int:
    """Run the load test. ``environ`` and ``transport`` exist for tests."""
    args = parse_args(argv)
    token = (environ if environ is not None else os.environ).get(TOKEN_ENV, "").strip()
    if not token:
        print(f"{TOKEN_ENV} is not set: put the bearer token in that environment variable.", file=sys.stderr)
        return 2
    http = httpx.AsyncClient(timeout=30.0, follow_redirects=False, transport=transport) if transport is not None else None
    try:
        client = GatewayClient(args.url, args.region, lambda: token, {args.tool}, http_client=http)
    except SecurityConfigurationError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2

    async def go() -> Report:
        try:
            return await run(client, args.tool, args.arguments, args.rps, args.duration)
        finally:
            await client.aclose()
            if http is not None:
                await http.aclose()

    report = asyncio.run(go())
    summary = report.summary()
    within = report.error_rate_pct <= args.max_error_rate_pct and report.percentile(99) <= args.max_p99_ms
    print(json.dumps({**summary, "limits": {"max_p99_ms": args.max_p99_ms, "max_error_rate_pct": args.max_error_rate_pct}, "within_limits": within}, indent=2))
    return 0 if within else 1


if __name__ == "__main__":
    sys.exit(main())
