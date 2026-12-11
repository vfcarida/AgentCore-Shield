"""Lambda entrypoint: ``response_pii_scrubber.handler.lambda_handler`` (Gateway RESPONSE interceptor).

Works with ordinary responses, with streamed events (``isStreamingResponse``; only the first
event may carry a status and headers), and with responses that a REQUEST interceptor
short-circuited with HTTP 403. The status code and headers are returned as received, so a
403 stays a 403. If the body cannot be scrubbed, the caller gets a generic 502 and never the
original body.
"""

from __future__ import annotations

import logging
from typing import Any

from strands_agentcore_shield.gateway_interceptor import (
    GatewayEvent,
    GatewayResponse,
    response_output,
    run_response_transform,
)

from .scrubber import scrub_body

LOG = logging.getLogger("response_pii_scrubber")


def transform(event: GatewayEvent, response: GatewayResponse) -> dict[str, Any]:
    """Scrub the response body and echo status and headers when they were given."""
    clean, counts = scrub_body(response.body)
    if counts:
        LOG.warning("response scrubbed", extra={"event": "response_scrubbed", "redactions": counts})
    return response_output(clean, response.status_code, response.headers)


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    """Handle a RESPONSE interceptor invocation. Fails closed."""
    return run_response_transform(event, transform)
