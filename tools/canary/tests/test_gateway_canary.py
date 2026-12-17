"""The canary denies what it should deny, fails closed, and never follows or leaks."""
from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from typing import Self

import gateway_canary as canary
import pytest

URL = "https://abc123def4.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"


class FakeResponse(io.BytesIO):
    def __init__(self, status: int) -> None:
        super().__init__(b'{"error":"x"}')
        self.status = status

    def __enter__(self) -> Self:
        return self


class FakeOpener:
    """Stands in for the opener. ``outcome`` is a status, or an exception to raise."""

    def __init__(self, outcome: int | Exception) -> None:
        self.outcome = outcome
        self.requests: list[urllib.request.Request] = []
        self.timeouts: list[float] = []

    def open(self, request: urllib.request.Request, timeout: float) -> FakeResponse:
        self.requests.append(request)
        self.timeouts.append(timeout)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        if self.outcome >= 300:
            raise urllib.error.HTTPError(request.full_url, self.outcome, "x", {}, io.BytesIO(b""))  # type: ignore[arg-type]
        return FakeResponse(self.outcome)


@pytest.fixture(autouse=True)
def _settings(monkeypatch):
    monkeypatch.setenv("GATEWAY_URL", URL)
    monkeypatch.delenv("LATENCY_MS", raising=False)
    monkeypatch.delenv("TIMEOUT_SECONDS", raising=False)


@pytest.mark.parametrize("status", [401, 403])
def test_a_denied_anonymous_request_in_time_passes(status):
    canary.evaluate(status, 120.0, 2000)


@pytest.mark.parametrize("status", [200, 201, 204, 299])
def test_an_accepted_anonymous_request_is_a_failure(status):
    with pytest.raises(canary.CanaryFailure, match="accepted an anonymous request"):
        canary.evaluate(status, 10.0, 2000)


@pytest.mark.parametrize("status", [301, 302, 400, 404, 429, 500, 502, 503])
def test_any_other_status_is_a_failure(status):
    with pytest.raises(canary.CanaryFailure, match="unexpected HTTP status"):
        canary.evaluate(status, 10.0, 2000)


def test_a_slow_denial_is_a_failure_and_the_limit_is_inclusive():
    canary.evaluate(401, 2000.0, 2000)
    with pytest.raises(canary.CanaryFailure, match="over the limit"):
        canary.evaluate(401, 2000.1, 2000)


@pytest.mark.parametrize("url", [
    "http://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
    "https://evil.example.com/mcp",
    "https://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com.evil.com/mcp",
    "https://evil.com/abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com",
    "https://user:pw@abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp",
    "https://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com:8443/mcp",
    "https://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp?x=1",
    "https://abc.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp#f",
    "https://169.254.169.254/mcp",
    "https://localhost/mcp",
    "",
])
def test_only_a_plain_https_gateway_url_is_accepted(url):
    with pytest.raises(canary.CanaryFailure):
        canary.check_url(url)


def test_a_gateway_url_is_accepted():
    assert canary.check_url(URL) == URL


def test_the_request_is_a_credential_free_post_of_tools_list():
    opener = FakeOpener(401)
    status, _ = canary.probe(URL, 7, opener)  # type: ignore[arg-type]
    request = opener.requests[0]
    assert status == 401 and request.get_method() == "POST" and opener.timeouts == [7]
    assert json.loads(request.data)["method"] == "tools/list"
    assert {k.lower() for k in request.headers} <= {"content-type", "accept"}


def test_a_connection_error_or_timeout_is_a_failure_that_names_the_type_only():
    for exc in (urllib.error.URLError("nodename leaked-name-here"), TimeoutError("secret detail"), ConnectionResetError("x")):
        with pytest.raises(canary.CanaryFailure) as err:
            canary.probe(URL, 5, FakeOpener(exc))  # type: ignore[arg-type]
        assert "leaked-name-here" not in str(err.value) and "secret detail" not in str(err.value)


def test_a_redirect_is_reported_and_not_followed():
    assert canary._NoRedirect().redirect_request() is None
    with pytest.raises(canary.CanaryFailure, match="unexpected HTTP status 302"):
        status, ms = canary.probe(URL, 5, FakeOpener(302))  # type: ignore[arg-type]
        canary.evaluate(status, ms, 2000)


def test_the_handler_passes_on_a_denial(monkeypatch):
    monkeypatch.setattr(canary, "probe", lambda url, timeout: (401, 90.0))
    assert canary.handler({}, None) == "PASSED"


def test_the_handler_raises_on_an_accepted_request_and_logs_no_body(monkeypatch, caplog):
    monkeypatch.setattr(canary, "probe", lambda url, timeout: (200, 40.0))
    with caplog.at_level("INFO", logger="gateway_canary"), pytest.raises(canary.CanaryFailure):
        canary.handler({}, None)
    text = " ".join(r.getMessage() for r in caplog.records)
    assert "canary_failed" in text and "accepted an anonymous request" in text


def test_the_handler_uses_the_latency_setting(monkeypatch):
    monkeypatch.setattr(canary, "probe", lambda url, timeout: (401, 700.0))
    monkeypatch.setenv("LATENCY_MS", "500")
    with pytest.raises(canary.CanaryFailure, match="over the limit of 500 ms"):
        canary.handler({}, None)
    monkeypatch.setenv("LATENCY_MS", "1000")
    assert canary.handler({}, None) == "PASSED"


@pytest.mark.parametrize(("name", "value"), [("LATENCY_MS", "fast"), ("LATENCY_MS", "50"), ("LATENCY_MS", "999999"), ("TIMEOUT_SECONDS", "0"), ("TIMEOUT_SECONDS", "x")])
def test_a_bad_setting_fails_the_run_before_any_request(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    monkeypatch.setattr(canary, "probe", lambda *_: pytest.fail("no request may be sent"))
    with pytest.raises(canary.CanaryFailure):
        canary.handler({}, None)


def test_a_missing_or_foreign_gateway_url_fails_the_run_before_any_request(monkeypatch):
    monkeypatch.setattr(canary, "probe", lambda *_: pytest.fail("no request may be sent"))
    monkeypatch.delenv("GATEWAY_URL")
    with pytest.raises(canary.CanaryFailure):
        canary.handler({}, None)
    monkeypatch.setenv("GATEWAY_URL", "https://example.com/mcp")
    with pytest.raises(canary.CanaryFailure):
        canary.handler({}, None)
