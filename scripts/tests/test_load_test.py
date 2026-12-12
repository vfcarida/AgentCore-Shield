"""scripts/load_test.py: it refuses without confirmation, keeps the Gateway checks, and reports what it measured."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import httpx
import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("load_test", REPO / "scripts" / "load_test.py")
assert spec and spec.loader
load_test = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = load_test  # a dataclass looks its module up here
spec.loader.exec_module(load_test)

URL = "https://abc123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
TOOL = "customer-db___query_customer"
TOKEN = "header.payload.signature-not-a-real-token"
BASE = ["--url", URL, "--region", "us-east-1", "--tool", TOOL, "--arguments", '{"customerId": "c-1"}', "--rps", "50", "--duration", "0.2", "--i-own-this-gateway"]


def ok_transport(calls: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if calls is not None:
            calls.append(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}})

    return httpx.MockTransport(handler)


def test_it_refuses_to_send_without_the_confirmation(capsys):
    with pytest.raises(SystemExit) as stop:
        load_test.parse_args([a for a in BASE if a != "--i-own-this-gateway"])
    assert stop.value.code == 2
    assert "--i-own-this-gateway" in capsys.readouterr().err


@pytest.mark.parametrize(
    "override",
    [["--rps", "51"], ["--rps", "0"], ["--rps", "-1"], ["--duration", "3601"], ["--duration", "0"], ["--arguments", "not json"], ["--arguments", "[1]"]],
)
def test_the_rate_the_time_and_the_arguments_are_limited(override):
    argv = [*BASE, *override]  # the later flag wins in argparse
    with pytest.raises(SystemExit) as stop:
        load_test.parse_args(argv)
    assert stop.value.code == 2


def test_the_limits_are_the_documented_ones():
    assert load_test.MAX_RPS == 50.0 and load_test.MAX_DURATION_SECONDS == 3600.0
    args = load_test.parse_args([*BASE[:-1][:8], "--i-own-this-gateway"])
    assert args.rps == 5.0 and args.duration == 60.0 and args.max_p99_ms == 1000.0 and args.max_error_rate_pct == 0.1


def test_without_a_token_nothing_is_sent(capsys):
    def boom(_: httpx.Request) -> httpx.Response:
        raise AssertionError("a request was sent")

    assert load_test.main(BASE, environ={}, transport=httpx.MockTransport(boom)) == 2
    assert "GATEWAY_TOKEN" in capsys.readouterr().err


def test_a_url_that_is_not_a_gateway_is_refused_and_nothing_is_sent(capsys):
    def boom(_: httpx.Request) -> httpx.Response:
        raise AssertionError("a request was sent")

    argv = ["--url", "https://example.com/mcp", *BASE[2:]]
    assert load_test.main(argv, environ={"GATEWAY_TOKEN": TOKEN}, transport=httpx.MockTransport(boom)) == 2
    assert "refused" in capsys.readouterr().err


def test_a_run_within_the_limits_exits_zero_and_never_prints_the_token(capsys):
    calls: list[httpx.Request] = []
    assert load_test.main(BASE, environ={"GATEWAY_TOKEN": TOKEN}, transport=ok_transport(calls)) == 0
    out = capsys.readouterr()
    report = json.loads(out.out)
    assert report["sent"] == 10 and report["ok"] == 10 and report["failures"] == 0 and report["within_limits"] is True
    assert TOKEN not in out.out and TOKEN not in out.err
    assert len(calls) == 10 and all(c.headers["authorization"] == f"Bearer {TOKEN}" for c in calls)
    body = json.loads(calls[0].content)
    assert body["method"] == "tools/call" and body["params"] == {"name": TOOL, "arguments": {"customerId": "c-1"}}


def test_gateway_failures_count_against_the_error_budget_and_exit_one(capsys):
    transport = httpx.MockTransport(lambda _: httpx.Response(500, json={}))
    assert load_test.main(BASE, environ={"GATEWAY_TOKEN": TOKEN}, transport=transport) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["failures"] == 10 and report["error_rate_pct"] == 100.0 and report["within_limits"] is False


def test_tool_errors_count_too():
    body = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "no"}], "isError": True}}
    transport = httpx.MockTransport(lambda _: httpx.Response(200, json=body))
    client = load_test.GatewayClient(URL, "us-east-1", lambda: TOKEN, {TOOL}, http_client=httpx.AsyncClient(transport=transport))
    report = asyncio.run(load_test.run(client, TOOL, {}, rps=50, duration=0.1))
    assert report.tool_errors == 5 and report.ok == 0 and report.error_rate_pct == 100.0


def test_p99_above_the_limit_exits_one_even_with_no_errors(capsys):
    async def slow(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.05)  # a real wait: the clock of some systems is too coarse to see a fast mock
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}], "isError": False}})

    argv = [*BASE, "--max-p99-ms", "10"]
    assert load_test.main(argv, environ={"GATEWAY_TOKEN": TOKEN}, transport=httpx.MockTransport(slow)) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["failures"] == 0 and report["latency_ms"]["p99"] >= 40 and report["within_limits"] is False
    assert load_test.main([*BASE, "--max-p99-ms", "5000"], environ={"GATEWAY_TOKEN": TOKEN}, transport=httpx.MockTransport(slow)) == 0


def test_calls_start_on_a_fixed_schedule_and_do_not_wait_for_each_other():
    now = [0.0]
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(round(seconds, 6))
        now[0] += seconds

    client = load_test.GatewayClient(URL, "us-east-1", lambda: TOKEN, {TOOL}, http_client=httpx.AsyncClient(transport=ok_transport()))
    report = asyncio.run(load_test.run(client, TOOL, {}, rps=4, duration=1, clock=lambda: now[0], sleep=fake_sleep))
    assert report.sent == 4 and report.ok == 4
    assert slept == [0.25, 0.25, 0.25]  # the first call is at once, then one every quarter of a second


def test_percentiles_use_the_nearest_rank_method():
    report = load_test.Report(sent=100, latencies_ms=[float(i) for i in range(1, 101)])
    assert report.percentile(50) == 50.0 and report.percentile(95) == 95.0 and report.percentile(99) == 99.0 and report.percentile(100) == 100.0
    assert load_test.Report().percentile(99) == 0.0 and load_test.Report().error_rate_pct == 0.0
