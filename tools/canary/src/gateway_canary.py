"""CloudWatch Synthetics canary: the MCP Gateway is up, fast enough, and denies an anonymous caller.

The canary sends one JSON-RPC ``tools/list`` request to the Gateway with no credentials. A healthy, fail-closed Gateway
answers 401 (or 403) quickly. The run FAILS when:

* the Gateway answers 2xx. An anonymous caller was accepted, which is a security failure, not an availability one.
* the Gateway answers anything else (5xx, a redirect, an unexpected 4xx), or does not answer in time.
* the answer takes longer than ``LATENCY_MS``.

It holds no credentials and calls no tool, so a run changes nothing and costs nothing beyond the request. It does not
prove that an authenticated call works: that needs a client of its own, see docs/CANARY.md.

Settings (environment variables of the canary): ``GATEWAY_URL`` (required, an AgentCore Gateway URL), ``LATENCY_MS``
(default 2000), ``TIMEOUT_SECONDS`` (default 10).

This file runs inside the Synthetics runtime (Python 3.12) as ``gateway_canary.handler`` and uses the standard library
only. The tests run it outside the runtime.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

try:  # inside the Synthetics runtime
    from aws_synthetics.common import synthetics_logger as logger
except ImportError:  # tests, and a developer's machine
    import logging

    logger = logging.getLogger("gateway_canary")

# Only an AgentCore Gateway host: the canary must not become a way to make the runtime call another address.
_HOST = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\.gateway\.bedrock-agentcore\.[a-z0-9-]{1,32}\.amazonaws\.com")
DENIED = frozenset({401, 403})
DEFAULT_LATENCY_MS = 2000
DEFAULT_TIMEOUT_SECONDS = 10
_BODY = json.dumps({"jsonrpc": "2.0", "id": "canary", "method": "tools/list"}).encode()


class CanaryFailure(Exception):
    """The check failed. The message holds a status, a number or a reason, never the response body."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer to report, not an address to follow."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def check_url(url: str) -> str:
    """Return ``url`` if it is an https AgentCore Gateway URL, else raise ``CanaryFailure``."""
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.username or parts.password or parts.port is not None or parts.query or parts.fragment:
        raise CanaryFailure("GATEWAY_URL must be a plain https URL")
    if not parts.hostname or not _HOST.fullmatch(parts.hostname):
        raise CanaryFailure("GATEWAY_URL is not an AgentCore Gateway host")
    return url


def _number(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name)
    if raw in (None, ""):
        return default
    try:
        value = int(str(raw))
    except ValueError:
        raise CanaryFailure(f"{name} must be a whole number") from None
    if not low <= value <= high:
        raise CanaryFailure(f"{name} must be from {low} to {high}")
    return value


def probe(url: str, timeout: float, opener: urllib.request.OpenerDirector | None = None) -> tuple[int, float]:
    """Send the anonymous request. Return the HTTP status and the time to the answer in milliseconds."""
    opener = opener or urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(
        url, data=_BODY, method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
    )
    start = time.monotonic()
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            response.read(1)  # the status line and the first bytes are the answer; the body is not kept
    except urllib.error.HTTPError as exc:  # urllib raises for 3xx (no redirect), 4xx and 5xx
        status = exc.code
        exc.close()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CanaryFailure(f"no answer from the Gateway ({type(exc).__name__})") from None
    return status, (time.monotonic() - start) * 1000


def evaluate(status: int, elapsed_ms: float, latency_ms: int) -> None:
    """Raise ``CanaryFailure`` unless the Gateway denied the anonymous request in time."""
    if 200 <= status < 300:
        raise CanaryFailure(f"the Gateway accepted an anonymous request (HTTP {status})")
    if status not in DENIED:
        raise CanaryFailure(f"unexpected HTTP status {status}")
    if elapsed_ms > latency_ms:
        raise CanaryFailure(f"the answer took {elapsed_ms:.0f} ms, over the limit of {latency_ms} ms")


def handler(event: Any, context: Any) -> str:
    """Synthetics entry point. Raises ``CanaryFailure`` when the check fails, which marks the run as failed."""
    del event, context
    url = check_url(os.environ.get("GATEWAY_URL", ""))
    latency_ms = _number("LATENCY_MS", DEFAULT_LATENCY_MS, 100, 30_000)
    timeout = _number("TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS, 1, 50)
    host = urlsplit(url).hostname
    try:
        status, elapsed_ms = probe(url, timeout)
        evaluate(status, elapsed_ms, latency_ms)
    except CanaryFailure as exc:
        logger.error(json.dumps({"event": "canary_failed", "host": host, "reason": str(exc)}))
        raise
    logger.info(json.dumps({"event": "canary_passed", "host": host, "status": status, "elapsedMs": round(elapsed_ms)}))
    return "PASSED"
