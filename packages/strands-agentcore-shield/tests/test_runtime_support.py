import asyncio
import json
import logging
import signal

import pytest

from strands_agentcore_shield.errors import SecurityConfigurationError
from strands_agentcore_shield.runtime_support import (
    JsonFormatter,
    ModeProvider,
    PingState,
    ShieldMode,
    ShutdownCoordinator,
    bootstrap_from_env,
    load_ssm_config,
)


class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


def test_ping_reads_never_change_state():
    clock = Clock()
    ping = PingState(clock)
    first = ping.snapshot()
    for _ in range(100):
        clock.now += 30
        assert ping.snapshot() == first
    assert first == {"status": "Healthy", "time_of_last_update": 1000}


def test_ping_timestamp_changes_only_on_status_flip():
    clock = Clock()
    ping = PingState(clock)
    clock.now = 1100
    with ping.track():
        assert ping.snapshot() == {"status": "HealthyBusy", "time_of_last_update": 1100}
        clock.now = 1200
        with ping.track():  # nested invocation: no flip
            assert ping.snapshot()["time_of_last_update"] == 1100
        assert ping.snapshot()["status"] == "HealthyBusy"
    clock.now = 1300
    assert ping.snapshot() == {"status": "Healthy", "time_of_last_update": 1200}


def test_ping_recovers_when_the_invocation_raises():
    ping = PingState(Clock())
    with pytest.raises(RuntimeError):
        with ping.track():
            raise RuntimeError("x")
    assert ping.snapshot()["status"] == "Healthy"


def test_sigterm_marks_draining_and_calls_previous_handler():
    seen = []
    previous = signal.signal(signal.SIGTERM, lambda s, f: seen.append(s))
    coordinator = ShutdownCoordinator()
    try:
        coordinator.install_signal_handlers()
        assert not coordinator.draining
        signal.raise_signal(signal.SIGTERM)
        assert coordinator.draining
        assert seen == [signal.SIGTERM]
    finally:
        signal.signal(signal.SIGTERM, previous)


def test_shutdown_callbacks_run_once_in_reverse_and_survive_errors():
    order = []
    coordinator = ShutdownCoordinator()

    async def second():
        order.append("second")

    def broken():
        raise RuntimeError("boom")

    coordinator.add_callback(lambda: order.append("first"))
    coordinator.add_callback(broken)
    coordinator.add_callback(second)
    asyncio.run(coordinator.run_callbacks())
    asyncio.run(coordinator.run_callbacks())
    assert order == ["second", "first"]
    assert coordinator.draining


class FakeSsm:
    def __init__(self, params, page_size=2):
        self.params, self.page_size, self.calls = params, page_size, []

    def get_parameters_by_path(self, **kw):
        self.calls.append(kw)
        start = int(kw.get("NextToken", 0))
        chunk = self.params[start : start + self.page_size]
        out = {"Parameters": chunk}
        if start + self.page_size < len(self.params):
            out["NextToken"] = str(start + self.page_size)
        return out


def p(name, value="v"):
    return {"Name": f"/shield/dev/sup/{name}", "Value": value}


def test_ssm_loader_paginates_decrypts_and_ignores_unknown_and_nested_keys():
    ssm = FakeSsm([p("a", "1"), p("b", "2"), p("secret_extra", "x"), {"Name": "/shield/dev/sup/c/d", "Value": "n"}, p("c", "3")])
    values = load_ssm_config(ssm, "/shield/dev/sup/", required=["a", "b"], optional=["c"])
    assert values == {"a": "1", "b": "2", "c": "3"}
    assert all(c["WithDecryption"] is True for c in ssm.calls) and len(ssm.calls) == 3


def test_ssm_loader_fails_closed_on_missing_or_empty():
    with pytest.raises(SecurityConfigurationError, match="a, b"):
        load_ssm_config(FakeSsm([p("c")]), "/shield/dev/sup", required=["a", "b"])
    with pytest.raises(SecurityConfigurationError):
        load_ssm_config(FakeSsm([p("a", "  ")]), "/shield/dev/sup", required=["a"])


def test_bootstrap_env():
    boot = bootstrap_from_env({"SHIELD_SSM_PREFIX": "/shield/dev/sup/", "AWS_REGION": "us-east-1"})
    assert (boot.ssm_prefix, boot.region) == ("/shield/dev/sup", "us-east-1")
    for env in ({}, {"SHIELD_SSM_PREFIX": "shield", "AWS_REGION": "us-east-1"}, {"SHIELD_SSM_PREFIX": "/x"}):
        with pytest.raises(SecurityConfigurationError):
            bootstrap_from_env(env)


@pytest.mark.parametrize(
    "raw,enabled,expected",
    [
        ("red", True, ShieldMode.RED),
        ("red", False, ShieldMode.BLUE),
        ("blue", True, ShieldMode.BLUE),
        ("RED", True, ShieldMode.BLUE),
        (" red", True, ShieldMode.BLUE),
        ("", True, ShieldMode.BLUE),
        (None, True, ShieldMode.BLUE),
    ],
)
def test_mode_provider_values(raw, enabled, expected):
    assert ModeProvider(lambda: raw, red_mode_enabled=enabled).current() is expected


def test_mode_provider_error_means_blue_and_ttl_is_honored():
    clock = Clock()
    value = {"v": "red"}
    calls = []

    def fetch():
        calls.append(1)
        if value["v"] == "boom":
            raise RuntimeError("ssm down")
        return value["v"]

    modes = ModeProvider(fetch, red_mode_enabled=True, ttl_seconds=10, clock=clock)
    assert modes.current() is ShieldMode.RED
    value["v"] = "blue"
    assert modes.current() is ShieldMode.RED and len(calls) == 1  # cached
    clock.now += 11
    assert modes.current() is ShieldMode.BLUE
    value["v"] = "boom"
    clock.now += 11
    assert modes.current() is ShieldMode.BLUE
    value["v"] = "red"
    clock.now += 11
    assert asyncio.run(modes.acurrent()) is ShieldMode.RED


def test_json_formatter_emits_only_known_fields():
    record = logging.LogRecord("x", logging.ERROR, __file__, 1, "run failed", None, None)
    record.request_id = "abc"
    record.authorization = "Bearer secret"
    data = json.loads(JsonFormatter().format(record))
    assert data["request_id"] == "abc" and "authorization" not in data and data["msg"] == "run failed"
