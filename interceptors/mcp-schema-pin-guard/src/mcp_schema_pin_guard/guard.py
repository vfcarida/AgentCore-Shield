"""The schema pin guard (REQUEST interceptor).

For every ``tools/call`` it does four things, in this order:

1. Parses the JSON-RPC request with strict models.
2. Rejects unsafe URL, OAuth, and command-like arguments (CVE-2025-6514, MCP05:2025).
3. Compares the live tool definition with the pinned fingerprint (CVE-2025-54136 MCPoison
   rug pull, MCP03:2025). A tool that is not pinned is denied.
4. Sets ``tenantId`` from the caller's token, replacing any value the caller sent.

Other methods (``server/discover``, ``tools/list``, and ``initialize`` from revisions before 2026-07-28) are
checked for shape and pass through, and so does ``notifications/initialized``. The guard keeps no session state,
but the Gateway may: a Gateway on MCP 2025-03-26 or 2025-06-18 requires ``initialize`` and ``Mcp-Session-Id``
(first live run), which ``GatewayClient`` handles. MCP 2026-07-28 removed both and carries the version in
``params._meta``.
A ``tools/call`` with other params (for example the ``inputResponses`` of a multi round-trip retry) is refused,
because no tool here asks for input.
"""

from __future__ import annotations

import hmac
import logging
import time
import uuid
from collections.abc import Callable
from typing import Any

from pydantic import ValidationError
from strands_agentcore_shield.alerts import SnsAlertSink
from strands_agentcore_shield.errors import AuthenticationError
from strands_agentcore_shield.gateway_interceptor import (
    CODE_DENIED,
    CODE_INVALID,
    Allow,
    Block,
    GuardResult,
    InterceptorContractError,
    RequestContext,
    bind_identity,
    identity_from_headers,
)

from .models import ArgumentRejected, JsonRpcRequest, ToolsCallParams, validate_arguments
from .pins import PinStore
from .schema_source import SchemaSource

LOG = logging.getLogger("mcp_schema_pin_guard")


class SchemaPinGuard:
    """REQUEST guard for tool-definition drift and unsafe tool arguments."""

    def __init__(
        self,
        pins: PinStore,
        schemas: SchemaSource,
        alerts: SnsAlertSink | None = None,
        tenant_claim: str = "tenant_id",
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Create the guard. ``alerts`` is optional; mismatches are always logged."""
        self._pins, self._schemas, self._alerts, self._tenant_claim, self._clock = pins, schemas, alerts, tenant_claim, clock

    def __call__(self, ctx: RequestContext) -> GuardResult:
        """Decide for one request. Raises if the pins or schemas cannot be read (the chain blocks)."""
        request_id = uuid.uuid4().hex
        try:
            envelope = JsonRpcRequest.model_validate(ctx.body)
        except ValidationError:
            return Block(400, CODE_INVALID, "Request blocked: malformed JSON-RPC request.", {"requestId": request_id}, {"reason": "bad_envelope", "request_id": request_id})
        if envelope.method != "tools/call":
            return Allow(ctx.body)
        try:
            call = ToolsCallParams.model_validate(envelope.params or {})
        except ValidationError:
            return Block(400, CODE_INVALID, "Request blocked: malformed tool call.", {"requestId": request_id}, {"reason": "bad_tool_call", "request_id": request_id})

        tool = call.name
        try:
            validate_arguments(call.arguments)
        except ArgumentRejected as exc:
            return Block(
                403, CODE_DENIED, "Request blocked: an argument is not allowed.",
                {"requestId": request_id, "reason": exc.code}, {"tool": tool, "reason": exc.code, "request_id": request_id},
            )

        pins = self._pins.get()
        current = self._schemas.fingerprint(tool)
        expected = (pins.tools if current.kind == "tool" else pins.targets).get(current.key)
        if expected is None:
            return Block(403, CODE_DENIED, "Request blocked: the tool is not pinned.", {"requestId": request_id}, {"tool": tool, "reason": "not_pinned", "request_id": request_id})
        if not hmac.compare_digest(expected, current.sha256):
            self._alert_mismatch(tool, expected, current.sha256, request_id)
            return Block(
                403, CODE_DENIED, "Request blocked: the tool definition changed after it was pinned.",
                {"requestId": request_id}, {"tool": tool, "reason": "schema_mismatch", "expected_hash": expected, "actual_hash": current.sha256, "request_id": request_id},
            )

        try:
            identity = identity_from_headers(ctx.event.headers, self._tenant_claim)
            arguments = bind_identity(tool, call.arguments, identity)
        except (AuthenticationError, InterceptorContractError):
            return Block(403, CODE_DENIED, "Request blocked: caller identity could not be established.", {"requestId": request_id}, {"tool": tool, "reason": "no_identity", "request_id": request_id})
        params: dict[str, Any] = {**(envelope.params or {}), "arguments": arguments}
        return Allow({**ctx.body, "params": params})

    def _alert_mismatch(self, tool: str, expected: str, actual: str, request_id: str) -> None:
        LOG.error("tool definition mismatch", extra={"event": "schema_mismatch", "tool": tool, "expected_hash": expected, "actual_hash": actual, "request_id": request_id})
        if self._alerts is not None:
            self._alerts.publish({
                "event": "tool_schema_mismatch", "severity": "HIGH", "requestId": request_id, "tool": tool,
                "expectedHash": expected, "actualHash": actual, "ts": int(self._clock()),
            })
