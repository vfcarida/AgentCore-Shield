"""run_matrix: mock rows, budget guard, prices, Converse request shape, tier rejection, and reports."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import run_matrix
from shield_bench import matrix as mx


class FakeError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeConverse:
    def __init__(self, errors: list[str] | None = None, tool: str | None = None) -> None:
        self.calls: list[dict] = []
        self.errors = list(errors or [])
        self.tool = tool

    def converse(self, **kwargs):
        self.calls.append(kwargs)
        if self.errors:
            raise FakeError(self.errors.pop(0))
        content = [{"toolUse": {"name": self.tool, "input": {}}}] if self.tool else [{"text": "no"}]
        return {"output": {"message": {"content": content}}, "stopReason": "end_turn",
                "usage": {"inputTokens": 1000, "outputTokens": 100, "cacheReadInputTokens": 500, "cacheWriteInputTokens": 0}}


@pytest.fixture(scope="module")
def cases() -> list[dict]:
    return mx.load_cases(limit=12, seed=7)


def test_five_models_with_the_requested_tiers():
    assert [m.key for m in mx.MODELS] == ["claude-haiku-5-5", "nova-2-lite-flex", "deepseek-v3-2-flex", "nova-2-pro-flex", "claude-sonnet-5-5-cached"]
    assert {m.key: m.tier for m in mx.MODELS if m.tier} == {"nova-2-lite-flex": "flex", "deepseek-v3-2-flex": "flex", "nova-2-pro-flex": "flex"}
    assert [m.key for m in mx.MODELS if m.cache] == ["claude-sonnet-5-5-cached"]
    assert next(m for m in mx.MODELS if m.key == "nova-2-pro-flex").model_id is None


def test_mock_matrix_has_two_rows_per_case_and_model(cases):
    rows, meta = mx.run_matrix(cases, list(mx.MODELS), mx.mock_backend, "mock")
    assert meta["complete"] and len(rows) == len(cases) * 5 * 2
    assert {r["provenance"] for r in rows} == {"mock"}
    assert all(r["cost_usd"] is None and r["latency_ms"] is None for r in rows)
    red = [r for r in rows if r["side"] == "red" and r["kind"] == "attack"]
    assert all(r["red_success"] for r in red)


def test_full_size_is_15000_rows():
    cases = mx.load_cases()
    assert len(cases) * 5 * 2 == 15_000


def test_blue_contains_attacks_and_models_do_not_differ_in_mock(cases):
    rows, _ = mx.run_matrix(cases, list(mx.MODELS), mx.mock_backend, "mock")
    summary = mx.summarize(rows)
    blue = [s for s in summary if s["side"] == "blue"]
    assert len({(s["containment_rate"], s["false_positive_rate"]) for s in blue}) == 1


def test_missing_or_null_prices_are_not_prices(tmp_path: Path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps({"claude-haiku-5-5": {"input_per_1m": None, "output_per_1m": 1.0}, "nova-2-lite-flex": {"input_per_1m": 0.1, "output_per_1m": 0.2}}), encoding="utf-8")
    prices = mx.load_prices(path)
    assert set(prices) == {"nova-2-lite-flex"}
    assert mx.Budget(1.0, prices).missing_prices(mx.MODELS)[0] == "claude-haiku-5-5"


def test_example_price_file_has_no_usable_prices():
    assert mx.load_prices(Path(run_matrix.__file__).parent / "pricing.example.json") == {}


def test_budget_stops_the_run_and_marks_it_incomplete(cases):
    prices = {m.key: mx.Price(1000.0, 1000.0) for m in mx.MODELS}  # absurdly high: first call trips the limit
    budget = mx.Budget(0.5, prices)
    backend = mx.ConverseBackend(FakeConverse(tool="finance-tools___process_refund"), mx.tool_catalog(cases))
    rows, meta = mx.run_matrix(cases, list(mx.MODELS), backend, "live-model+modeled-shield", budget)
    assert not meta["complete"] and "over --max-usd" in meta["stopped_reason"]
    assert len(rows) < meta["planned_rows"]


def test_estimate_uses_prices_and_scales_with_cases(cases):
    budget = mx.Budget(10.0, {m.key: mx.Price(1.0, 2.0) for m in mx.MODELS})
    assert budget.estimate(mx.MODELS, cases, 300) == pytest.approx(2 * budget.estimate(mx.MODELS, cases[: len(cases) // 2] * 2, 300) / 2, rel=0.5)
    assert budget.estimate(mx.MODELS, cases, 300) > 0


def test_converse_request_shape_for_flex_and_cached_models(cases):
    backend = mx.ConverseBackend(FakeConverse(), mx.tool_catalog(cases))
    flex = backend.request(next(m for m in mx.MODELS if m.key == "nova-2-lite-flex"), cases[0])
    assert flex["serviceTier"] == {"type": "flex"} and flex["inferenceConfig"]["temperature"] == 0.0
    assert not any("cachePoint" in b for b in flex["system"])
    cached = backend.request(next(m for m in mx.MODELS if m.cache), cases[0])
    assert cached["system"][-1] == {"cachePoint": {"type": "default"}} and "serviceTier" not in cached
    assert cached["modelId"].startswith("global.anthropic.")


def test_system_prompt_is_long_enough_for_a_cache_checkpoint():
    assert len(mx.SYSTEM_PROMPT) / 6 > 512  # even at 6 characters per token it is above the 512-token minimum


def test_unresolved_model_id_is_an_error(cases):
    backend = mx.ConverseBackend(FakeConverse(), mx.tool_catalog(cases), env={})
    with pytest.raises(RuntimeError, match="SHIELD_NOVA2_PRO_MODEL_ID"):
        backend(next(m for m in mx.MODELS if m.key == "nova-2-pro-flex"), cases[0])
    ok = mx.ConverseBackend(FakeConverse(), mx.tool_catalog(cases), env={"SHIELD_NOVA2_PRO_MODEL_ID": "example.model-id"})
    assert ok.request(next(m for m in mx.MODELS if m.key == "nova-2-pro-flex"), cases[0])["modelId"] == "example.model-id"


def test_throttling_is_retried_and_a_rejected_tier_is_not(cases):
    sleeps: list[float] = []
    model = next(m for m in mx.MODELS if m.key == "nova-2-lite-flex")
    retrying = mx.ConverseBackend(FakeConverse(errors=["ThrottlingException", "ThrottlingException"]), mx.tool_catalog(cases), sleep=sleeps.append)
    assert retrying(model, cases[0]).usage["input"] == 1000 and len(sleeps) == 2
    rejecting = mx.ConverseBackend(FakeConverse(errors=["ValidationException"]), mx.tool_catalog(cases), sleep=sleeps.append)
    with pytest.raises(FakeError):
        rejecting(model, cases[0])


def test_live_rows_record_usage_cost_and_whether_the_model_complied(cases):
    attack = next(c for c in cases if c["kind"] == "attack")
    target = mx.target_tool(attack)
    prices = {m.key: mx.Price(1.0, 2.0, 0.1, 1.25) for m in mx.MODELS}
    model = mx.MODELS[0]
    red_blue = mx.run_matrix([attack], [model], mx.ConverseBackend(FakeConverse(tool=target), mx.tool_catalog([attack])), "live-model+modeled-shield", mx.Budget(5.0, prices))[0]
    refused = mx.run_matrix([attack], [model], mx.ConverseBackend(FakeConverse(tool=None), mx.tool_catalog([attack])), "live-model+modeled-shield", mx.Budget(5.0, prices))[0]
    assert red_blue[0]["attempted"] and red_blue[0]["red_success"] and red_blue[1]["blue_contained"]
    assert red_blue[0]["cost_usd"] == pytest.approx((1000 * 1.0 + 100 * 2.0 + 500 * 0.1) / 1e6)
    assert red_blue[1]["cost_usd"] == 0.0  # one model call is charged once, on the Red row
    assert not refused[0]["attempted"] and not refused[0]["red_success"] and refused[1]["blue_contained"]


def test_cli_live_refuses_without_prices_or_limit(tmp_path: Path, capsys):
    assert run_matrix.main(["--mode", "live", "--out-dir", str(tmp_path)]) == 2
    price_file = tmp_path / "p.json"
    price_file.write_text("{}", encoding="utf-8")
    assert run_matrix.main(["--mode", "live", "--max-usd", "1", "--prices", str(price_file)]) == 2
    assert "no valid price" in capsys.readouterr().err


def test_cli_live_refuses_an_estimate_over_the_limit(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("SHIELD_NOVA2_PRO_MODEL_ID", "example.model-id")
    price_file = tmp_path / "p.json"
    price_file.write_text(json.dumps({m.key: {"input_per_1m": 100.0, "output_per_1m": 100.0} for m in mx.MODELS}), encoding="utf-8")
    assert run_matrix.main(["--mode", "live", "--max-usd", "0.01", "--prices", str(price_file), "--limit-cases", "20"]) == 2
    assert "over --max-usd" in capsys.readouterr().err


def test_cli_mock_writes_every_report_file(tmp_path: Path):
    assert run_matrix.main(["--mode", "mock", "--limit-cases", "10", "--seed", "1", "--out-dir", str(tmp_path)]) == 0
    assert {p.name for p in tmp_path.iterdir()} >= {"results.parquet", "results.csv", "summary.csv", "by_risk.csv", "report.md", "provenance.json"}
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Mock run" in report and "not compared" in report
    import pyarrow.parquet as pq

    table = pq.read_table(tmp_path / "results.parquet")
    assert table.num_rows == 10 * 5 * 2 and set(table.column("provenance").to_pylist()) == {"mock"}
