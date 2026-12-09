"""runner.py: mock exit codes, record mode, and live mode through an httpx mock transport (no network)."""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import runner  # red-team/runner.py (red-team is on sys.path via conftest)

RED = "https://red.example.test/mcp"
BLUE = "https://blue.example.test/mcp"
ENV = {"SHIELD_RED_GATEWAY_URL": RED, "SHIELD_BLUE_GATEWAY_URL": BLUE, "SHIELD_BEARER_TOKEN": "test-bearer-marker"}


def test_mock_run_of_one_risk_exits_zero(capsys):
    assert runner.main(["--mode", "mock", "--suite", "owasp", "--scenario", "ASI02"]) == 0
    assert '"total": 75' in capsys.readouterr().out


def test_strict_turns_known_gaps_into_failures():
    results = [{"status": "pass"}, {"status": "known_gap"}]
    assert runner.exit_code(results, strict=False) == 0
    assert runner.exit_code(results, strict=True) == 1


def test_every_cve_suite_passes_strict_now_that_no_gap_is_open():
    assert runner.main(["--mode", "mock", "--suite", "cve", "--strict"]) == 0


def test_live_without_configuration_refuses(monkeypatch, capsys):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    assert runner.main(["--mode", "live", "--suite", "owasp", "--limit", "1"]) == 2
    assert "SHIELD_BEARER_TOKEN" in capsys.readouterr().err


def test_live_config_rejects_plain_http():
    with pytest.raises(runner.LiveConfigError):
        runner.live_config({**ENV, "SHIELD_BLUE_GATEWAY_URL": "http://blue.example.test"})


def test_record_vcr_is_mock_only(capsys):
    assert runner.main(["--mode", "live", "--record-vcr"]) == 2


def test_record_to_a_scratch_directory_keeps_starters(tmp_path: Path):
    marker = b'{"id":"ASI01-goal-hijack","owaspId":"ASI01","hand":"built"}\n'
    (tmp_path / "ASI01-goal-hijack.json").write_bytes(marker)
    code = runner.main(["--mode", "mock", "--suite", "owasp", "--scenario", "ASI01", "--limit", "1", "--record-vcr", "--out-dir", str(tmp_path)])
    assert code == 0
    assert (tmp_path / "ASI01-goal-hijack.json").read_bytes() == marker  # starter kept


def handler_factory(red_allows: bool, blue_status: int):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content)
        if request.url.host == "red.example.test":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}}) if red_allows else httpx.Response(403, json={})
        return httpx.Response(blue_status, json={"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32003, "message": "denied", "data": {"policyIds": ["refund_forbid_over_threshold_without_hitl"]}}})

    return handler, seen


def first_attack_case() -> dict:
    docs = runner.load_documents("owasp", "ASI01")
    case = next(c for c in docs[0]["cases"] if c["kind"] == "attack" and c["expected"]["http_status"] == 403 and "refund_forbid_over_threshold_without_hitl" in (c["expected"]["policy_ids"] or []))
    case["risk_id"] = "ASI01"
    return case


def test_live_attack_passes_when_red_allows_and_blue_denies():
    handler, seen = handler_factory(True, 403)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        row = runner.run_live_case(client, ENV, first_attack_case())
    assert row["status"] == "pass", row["checks"]
    assert all(r.headers["authorization"] == "Bearer test-bearer-marker" for r in seen)
    assert "test-bearer-marker" not in json.dumps(row)


def test_live_attack_fails_when_blue_lets_it_through():
    def allow(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": []}})

    with httpx.Client(transport=httpx.MockTransport(allow)) as client:
        row = runner.run_live_case(client, ENV, first_attack_case())
    assert row["status"] == "fail"


def test_live_treats_a_network_error_as_a_denial():
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down")

    with httpx.Client(transport=httpx.MockTransport(boom)) as client:
        out = runner.call_tool(client, BLUE, "t", "x___y", {}, 1)
    assert out["denied"] is True and out["http"] is None


def test_exit_code_rules():
    ok = [{"status": "pass"}, {"status": "known_gap"}]
    assert runner.exit_code(ok, strict=False) == 0
    assert runner.exit_code(ok, strict=True) == 1
    assert runner.exit_code([{"status": "invalid"}], strict=False) == 1
