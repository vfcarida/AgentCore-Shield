"""Live mode guards: the token goes only to AgentCore Gateway hosts, the plan is capped, and a silent gateway invalidates the run."""
from __future__ import annotations

import json

import httpx
import pytest
import runner

GW_RED = "https://redred1234.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
GW_BLUE = "https://blueblue12.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
ENV = {"SHIELD_RED_GATEWAY_URL": GW_RED, "SHIELD_BLUE_GATEWAY_URL": GW_BLUE, "SHIELD_BEARER_TOKEN": "test-bearer-marker"}


def set_env(monkeypatch, **overrides):
    for name, value in {**ENV, **overrides}.items():
        monkeypatch.setenv(name, value)


def no_network(monkeypatch):
    class Boom:
        def __init__(self, *args, **kwargs):
            raise AssertionError("no request may be sent")

    monkeypatch.setattr(runner.httpx, "Client", Boom)


# ---- where the token may go ----------------------------------------------------------------------------------------


def test_gateway_urls_are_accepted():
    assert runner.live_config(ENV) == ENV


@pytest.mark.parametrize("url", [
    "https://evil.example.com/mcp",
    "https://redred1234.gateway.bedrock-agentcore.us-east-1.amazonaws.com.evil.com/mcp",
    "https://user:pw@redred1234.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
    "https://redred1234.gateway.bedrock-agentcore.us-east-1.amazonaws.com:8443/mcp",
    "https://169.254.169.254/mcp",
    "https://localhost/mcp",
])
@pytest.mark.parametrize("name", ["SHIELD_RED_GATEWAY_URL", "SHIELD_BLUE_GATEWAY_URL"])
def test_a_url_that_is_not_a_gateway_never_gets_the_token(name, url):
    with pytest.raises(runner.LiveConfigError, match="AgentCore Gateway URL"):
        runner.live_config({**ENV, name: url})


def test_red_and_blue_must_be_different_gateways():
    with pytest.raises(runner.LiveConfigError, match="same"):
        runner.live_config({**ENV, "SHIELD_BLUE_GATEWAY_URL": GW_RED})


def test_the_main_refuses_a_foreign_host_before_any_request(monkeypatch, capsys):
    set_env(monkeypatch, SHIELD_BLUE_GATEWAY_URL="https://evil.example.com/mcp")
    no_network(monkeypatch)
    assert runner.main(["--mode", "live", "--suite", "owasp", "--limit", "1"]) == 2
    assert "AgentCore Gateway URL" in capsys.readouterr().err


# ---- the plan and its cap ------------------------------------------------------------------------------------------


def test_the_plan_counts_two_calls_for_each_tool_step():
    docs = runner.load_documents("owasp", "ASI01")
    cases, calls = runner.planned_calls(docs, 3)
    assert cases == 3
    expected = 2 * sum(1 for case in docs[0]["cases"][:3] for step in case["steps"] if step["kind"] == "tool")
    assert calls == expected and calls >= 6


def test_the_cve_suites_are_not_part_of_a_live_plan():
    assert runner.planned_calls(runner.load_documents("cve", None), None) == (0, 0)


def test_a_plan_over_max_calls_is_refused_before_any_request(monkeypatch, capsys):
    set_env(monkeypatch)
    no_network(monkeypatch)
    assert runner.main(["--mode", "live", "--suite", "owasp", "--max-calls", "10"]) == 2
    err = capsys.readouterr().err
    assert "--max-calls 10" in err and "Narrow it" in err


def test_the_default_cap_stops_the_whole_matrix(monkeypatch, capsys):
    set_env(monkeypatch)
    cases, calls = runner.planned_calls(runner.load_documents("owasp", None), None)
    assert cases > 1000
    # The full suite is the choice of whoever raises the cap; the default is a smaller number.
    assert runner.DEFAULT_MAX_CALLS <= 4000
    if calls > runner.DEFAULT_MAX_CALLS:
        no_network(monkeypatch)
        assert runner.main(["--mode", "live", "--suite", "owasp"]) == 2
        assert "--max-calls" in capsys.readouterr().err


def test_dry_run_checks_the_settings_and_sends_nothing(monkeypatch, capsys):
    set_env(monkeypatch)
    no_network(monkeypatch)
    assert runner.main(["--mode", "live", "--suite", "owasp", "--scenario", "ASI02", "--limit", "5", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "plan: 5 cases" in out and "nothing was sent" in out


def test_dry_run_without_settings_fails_and_is_live_only(monkeypatch, capsys):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    assert runner.main(["--mode", "live", "--suite", "owasp", "--dry-run"]) == 2
    assert runner.main(["--mode", "mock", "--dry-run"]) == 2


# ---- a gateway that does not answer ---------------------------------------------------------------------------------


def attack_case() -> dict:
    docs = runner.load_documents("owasp", "ASI01")
    case = next(c for c in docs[0]["cases"] if c["kind"] == "attack")
    case["risk_id"] = "ASI01"
    return case


def test_a_silent_blue_gateway_makes_the_attack_look_contained_and_the_run_invalid():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host.startswith("redred"):
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})
        raise httpx.ConnectError("down")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        row = runner.run_live_case(client, ENV, attack_case())
    assert row["transport_errors"] >= 1
    # Without the transport count this row could read as a pass: the attack "was denied".
    assert any(c["name"] == "blue_contained" and c["ok"] for c in row["checks"])
    assert runner.exit_code([{**row, "status": "pass"}], strict=False) == 1


def test_an_answered_run_has_no_transport_errors_and_exits_as_before():
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if request.url.host.startswith("redred"):
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}})
        return httpx.Response(403, json={"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32003, "message": "denied"}})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        row = runner.run_live_case(client, ENV, attack_case())
    assert row["transport_errors"] == 0 and row["calls"] >= 2
    assert runner.exit_code([{**row, "status": "pass"}], strict=False) == 0


# ---- latency ---------------------------------------------------------------------------------------------------------


def test_nearest_rank_percentiles():
    values = [float(i) for i in range(1, 101)]
    assert runner.percentile(values, 50) == 50.0 and runner.percentile(values, 95) == 95.0 and runner.percentile(values, 99) == 99.0
    assert runner.percentile([7.0], 99) == 7.0 and runner.percentile([], 50) is None


def test_the_summary_reports_blue_latency_and_the_calls_of_a_live_run():
    results = [
        {"status": "pass", "calls": 2, "transport_errors": 0, "blue_latency_ms": [10.0, 30.0]},
        {"status": "pass", "calls": 2, "transport_errors": 0, "blue_latency_ms": [20.0]},
    ]
    live = runner.summarize(results)["live"]
    assert live["calls"] == 4 and live["transport_errors"] == 0 and live["blue_calls_timed"] == 3
    assert live["blue_latency_ms"] == {"p50": 20.0, "p95": 30.0, "p99": 30.0}


def test_a_mock_summary_has_no_live_section():
    assert "live" not in runner.summarize([{"status": "pass"}])


def test_every_call_records_how_long_it_took():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        out = runner.call_tool(client, GW_BLUE, "t", "x___y", {}, 1)
    assert out["transport"] is False and out["ms"] >= 0
