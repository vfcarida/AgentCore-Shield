import pytest
from moto import mock_aws

import memory_poisoning_guard.handler as handler
from memory_kit import BASE, FAR, TOPIC, Clock, call_event, make_tables, vec
from memory_poisoning_guard.config import MemoryGuardConfig
from memory_poisoning_guard.stores import BaselineStore, DynamoWriteRateTracker
from strands_agentcore_shield.errors import SecurityConfigurationError

ENV = {"BASELINE_TABLE": "baselines", "RATE_TABLE": "rate", "ALERT_TOPIC_ARN": TOPIC}


@mock_aws
def test_write_rate_tracker_counts_a_sliding_window_per_actor():
    db, clock = make_tables(), Clock()
    tracker = DynamoWriteRateTracker(db.Table("rate"), window_seconds=60, expected_per_window=5, clock=clock)
    signals = []
    for _ in range(20):
        clock.now += 1
        signals.append(tracker.record("tenant-a#actor-1"))
    assert signals[:5] == [0.0] * 5 and signals[5] > 0 and signals[-1] == 1.0
    assert tracker.record("tenant-a#actor-2") == 0.0, "another actor has its own window"
    clock.now += 61
    assert tracker.record("tenant-a#actor-1") == 0.0, "old writes leave the window"


@mock_aws
def test_write_rate_items_carry_a_ttl_for_cleanup():
    db, clock = make_tables(), Clock()
    DynamoWriteRateTracker(db.Table("rate"), 60, 5, clock=clock).record("k")
    item = db.Table("rate").scan()["Items"][0]
    assert int(item["ttl"]) == int(clock.now) + 60 + 300


@mock_aws
def test_baseline_is_a_moving_average_of_allowed_writes():
    db = make_tables()
    store = BaselineStore(db.Table("baselines"))
    assert store.get("t", "a") is None
    store.update("t", "a", BASE, alpha=0.1)
    assert store.get("t", "a") == pytest.approx(BASE, abs=1e-6)
    store.update("t", "a", FAR, alpha=0.1)
    merged = store.get("t", "a")
    assert merged[0] == pytest.approx(0.9, abs=1e-5) and merged[1] == pytest.approx(0.1, abs=1e-5)
    assert len(merged) == 1024
    assert store.get("t", "other") is None and store.get("other", "a") is None


def test_config_reads_environment_and_validates():
    cfg = MemoryGuardConfig.from_env({**ENV, "MEMORY_WRITE_TOOLS": "a___b, c___d", "SIGNAL_FLOORS": "off", "WRITE_RATE_EXPECTED": "9"})
    assert cfg.write_tools == {"a___b", "c___d"} and cfg.signal_floors is False and cfg.rate_expected == 9
    assert MemoryGuardConfig.from_env(ENV).signal_floors is True
    for bad in ({}, {**ENV, "ALERT_TOPIC_ARN": ""}, {**ENV, "WRITE_RATE_EXPECTED": "x"}, {**ENV, "BASELINE_ALPHA": "0"}, {**ENV, "MEMORY_WRITE_TOOLS": " , "}):
        with pytest.raises(SecurityConfigurationError):
            MemoryGuardConfig.from_env(bad)


def test_handler_fails_closed_when_the_function_is_misconfigured(monkeypatch):
    for key in ENV:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(handler, "_GUARD", None)
    out = handler.lambda_handler(call_event({"actorId": "a", "content": "x"}), None)
    assert out["interceptorOutputVersion"] == "1.0"
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 503


def test_handler_rejects_unsupported_contract_versions():
    event = call_event({"actorId": "a", "content": "x"})
    event["interceptorInputVersion"] = "2.0"
    assert handler.lambda_handler(event, None)["mcp"]["transformedGatewayResponse"]["statusCode"] == 503


def test_vec_helper_makes_unit_vectors():
    assert sum(x * x for x in vec(3, 4)) == pytest.approx(1.0)
