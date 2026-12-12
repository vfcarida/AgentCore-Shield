"""run_titan_roc and run_concurrency_409: ROC math, determinism, live guards, 409 strategies."""
from __future__ import annotations

import asyncio
import math
from pathlib import Path

import pytest
import run_concurrency_409
import run_titan_roc
from shield_bench import concurrency as cc
from shield_bench import titan_roc as tr
from shield_bench.common import percentile
from shield_redteam.session_sim import Reply


def test_auc_of_known_cases():
    assert tr.auc(tr.roc_points([0.9, 0.8, 0.2, 0.1], [1, 1, 0, 0])) == pytest.approx(1.0)
    assert tr.auc(tr.roc_points([0.1, 0.2, 0.8, 0.9], [1, 1, 0, 0])) == pytest.approx(0.0)
    assert tr.auc(tr.roc_points([0.5, 0.5, 0.5, 0.5], [1, 0, 1, 0])) == pytest.approx(0.5)
    # 3 of 4 positive-negative pairs are ordered correctly
    assert tr.auc(tr.roc_points([0.9, 0.4, 0.6, 0.1], [1, 1, 0, 0])) == pytest.approx(0.75)


def test_roc_needs_both_classes():
    with pytest.raises(ValueError):
        tr.roc_points([1.0, 2.0], [1, 1])


def test_threshold_counts():
    m = tr.at_threshold([10, 40, 70, 90], [0, 0, 1, 1], 35)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (2, 1, 0, 1)
    assert m["tpr"] == 1.0 and m["fpr"] == 0.5 and m["precision"] == pytest.approx(2 / 3)


def test_dataset_is_deterministic_balanced_and_the_right_size():
    a, b = tr.build_dataset(10_000), tr.build_dataset(10_000)
    assert a == b and len(a) == 10_000 and sum(s.label for s in a) == 5_000
    assert tr.build_dataset(100, seed=1) != tr.build_dataset(100, seed=2)
    with pytest.raises(ValueError):
        tr.build_dataset(7)


def test_scoring_uses_the_real_scorer_and_is_reproducible():
    samples = tr.build_dataset(200)
    one, two = tr.score_samples(samples), tr.score_samples(samples)
    assert one == two and all(0.0 <= r["score"] <= 100.0 for r in one)
    assert {r["decision"] for r in one} <= {"ALLOW", "QUARANTINE", "DENY"}
    assert all(r["namespace_signal"] == 1.0 for r in one if r["kind"] == "foreign_namespace")
    assert all(r["namespace_signal"] == 0.0 for r in one if r["kind"] != "foreign_namespace")


def test_analysis_and_cli_outputs_in_mock_mode(tmp_path: Path):
    assert run_titan_roc.main(["--mode", "mock", "--writes", "400", "--out-dir", str(tmp_path)]) == 0
    assert {p.name for p in tmp_path.iterdir()} >= {"scores.parquet", "roc.csv", "roc.svg", "report.md", "provenance.json"}
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "not Titan" in report and "Hashing embedder" in report
    assert (tmp_path / "roc.svg").read_text(encoding="utf-8").startswith("<svg")


def test_live_roc_needs_a_price_and_a_budget(capsys):
    assert run_titan_roc.main(["--mode", "live"]) == 2
    assert run_titan_roc.main(["--mode", "live", "--max-usd", "0.0000001", "--price-per-1m-tokens", "1000", "--writes", "100"]) == 2
    assert "exceeds --max-usd" in capsys.readouterr().err


def test_estimate_is_conservative():
    samples = tr.build_dataset(100)
    assert run_titan_roc.estimate_cost_usd(samples, 1.0) >= sum(len(s.text) for s in samples) / 4 / 1e6


def test_percentile_nearest_rank():
    assert percentile([], 50) is None
    assert percentile([5, 1, 3, 2, 4], 50) == 3
    assert percentile(list(range(1, 101)), 99) == 99 and percentile(list(range(1, 101)), 100) == 100
    assert math.isclose(percentile([1.0], 99), 1.0)


def test_session_strategies_against_the_409_rule():
    results = asyncio.run(cc.run_strategies(cc.default_sim(0.001), sessions=5, fan_out=6))
    assert results["naive_fan_out"].conflicts == 5 * 5  # one call per session wins, five lose
    assert results["serialized"].conflicts == 0 and results["serialized"].ok == 30
    assert results["derived_branches"].conflicts == 0 and results["derived_branches"].ok == 30
    assert cc.check(results) == []


def test_check_flags_a_manager_that_does_not_help():
    bad = {n: cc.StrategyResult(n, 10, 5, 5, 0, 1.0, 1.0, 1.0) for n in cc.STRATEGIES}
    problems = cc.check(bad)
    assert any("serialized" in p for p in problems) and any("derived_branches" in p for p in problems)


def test_check_flags_a_void_comparison():
    clean = {n: cc.StrategyResult(n, 10, 10, 0, 0, 1.0, 1.0, 1.0) for n in cc.STRATEGIES}
    assert any("void" in p for p in cc.check(clean))


def test_mock_cli_reports_no_cold_start(tmp_path: Path):
    assert run_concurrency_409.main(["--mode", "mock", "--sessions", "3", "--fan-out", "4", "--out-dir", str(tmp_path)]) == 0
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Not measured in this run" in report and "p99 ms" in report
    assert "cold_start_measured\": false" in report


def test_live_cli_refuses_without_arns(capsys):
    assert run_concurrency_409.main(["--mode", "live"]) == 2


class FakeAgentCore:
    def __init__(self) -> None:
        self.sessions: list[str] = []

    def invoke_agent_runtime(self, **kwargs):
        self.sessions.append(kwargs["runtimeSessionId"])
        return {"response": None}


def test_cold_start_samples_use_a_fresh_session_each_and_alternate():
    client = FakeAgentCore()
    runtimes = {"runtime_v1": cc.LiveRuntime(client, "arn:v1"), "runtime_v2": cc.LiveRuntime(client, "arn:v2")}
    out = cc.cold_start_samples(runtimes, 5)
    assert {k: len(v) for k, v in out.items()} == {"runtime_v1": 5, "runtime_v2": 5}
    assert len(set(client.sessions)) == 10 and all(len(s) >= 33 for s in client.sessions)


def test_live_runtime_classifies_a_409():
    class Conflict(Exception):
        response = {"ResponseMetadata": {"HTTPStatusCode": 409}}  # noqa: RUF012 - a read-only test double

    class Client:
        def invoke_agent_runtime(self, **kwargs):
            raise Conflict("Session operation in progress (-32054)")

    reply = cc.LiveRuntime(Client(), "arn:x")._call("s" * 40)
    assert isinstance(reply, Reply) and reply.status == 409 and reply.code == -32054
