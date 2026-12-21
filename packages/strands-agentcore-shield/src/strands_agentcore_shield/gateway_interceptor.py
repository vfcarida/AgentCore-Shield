"""Contract helpers for AgentCore Gateway Lambda interceptors (MCP targets, version 1.0).

Input (``interceptorInputVersion`` ``"1.0"``)::

    {"interceptorInputVersion": "1.0",
     "mcp": {"rawGatewayRequest": {"body": "<raw>"},
             "gatewayRequest": {"path": "/mcp", "httpMethod": "POST",
                                "headers": {...},          # only if passRequestHeaders is true
                                "body": {<json-rpc>}},
             "gatewayResponse": {"statusCode": 200, "headers": {...},   # RESPONSE only
                                 "body": {...}, "isStreamingResponse": true}}}

Output (``interceptorOutputVersion`` ``"1.0"``)::

    {"interceptorOutputVersion": "1.0",
     "mcp": {"transformedGatewayRequest": {"body": {...}},
             "transformedGatewayResponse": {"statusCode": 403, "body": {...}}}}

If the output carries ``transformedGatewayResponse``, the Gateway answers with it at once
and skips the target. The RESPONSE interceptor, if configured, still runs and receives that
short-circuit response.

Failure policy: the Gateway has no ``failurePolicy`` setting. An interceptor invocation that
errors or times out (30 s limit) fails the request. This module adds fail-closed behavior
inside the handler: any exception becomes an explicit block response.
"""

from __future__ import annotations

import base64
import json
import logging
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from .errors import AuthenticationError, ShieldError
from .memory_namespace import validate_value

INPUT_VERSION = "1.0"
OUTPUT_VERSION = "1.0"

CODE_DENIED = -32003
CODE_UNAVAILABLE = -32004
CODE_INVALID = -32600

LOG = logging.getLogger("shield.interceptor")


class InterceptorContractError(ShieldError):
    """Raised when an event does not follow the interceptor contract this module supports."""


@dataclass(frozen=True)
class GatewayResponse:
    """The ``gatewayResponse`` part of a RESPONSE interceptor event."""

    status_code: int | None
    headers: Mapping[str, Any] | None
    body: Any
    streaming: bool


@dataclass(frozen=True)
class GatewayEvent:
    """A parsed interceptor event."""

    point: Literal["REQUEST", "RESPONSE"]
    headers: Mapping[str, str]
    body: Any
    raw_body: str | None
    response: GatewayResponse | None


def parse_event(event: Any) -> GatewayEvent:
    """Parse and check an interceptor event.

    Raises:
        InterceptorContractError: If the version is not ``1.0``, the payload is not an MCP
            payload, or required parts are missing or have the wrong type.
    """
    if not isinstance(event, dict) or event.get("interceptorInputVersion") != INPUT_VERSION:
        raise InterceptorContractError("unsupported interceptor input version")
    mcp = event.get("mcp")
    if not isinstance(mcp, dict):
        raise InterceptorContractError("event has no mcp payload")
    request = mcp.get("gatewayRequest")
    if not isinstance(request, dict) or not isinstance(request.get("body"), dict):
        raise InterceptorContractError("gatewayRequest.body must be a JSON object")
    raw_headers = request.get("headers", {})
    if raw_headers is None:
        raw_headers = {}
    if not isinstance(raw_headers, dict):
        raise InterceptorContractError("gatewayRequest.headers must be an object")
    headers = {str(k).lower(): str(v) for k, v in raw_headers.items()}
    raw = mcp.get("rawGatewayRequest")
    raw_body = raw.get("body") if isinstance(raw, dict) and isinstance(raw.get("body"), str) else None

    response: GatewayResponse | None = None
    # A live REQUEST event carries "gatewayResponse": null (first live run), so null means absent.
    if mcp.get("gatewayResponse") is not None:
        gr = mcp["gatewayResponse"]
        if not isinstance(gr, dict):
            raise InterceptorContractError("gatewayResponse must be an object")
        status = gr.get("statusCode")
        if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
            raise InterceptorContractError("gatewayResponse.statusCode must be an integer")
        hdrs = gr.get("headers")
        response = GatewayResponse(
            status_code=status,
            headers=hdrs if isinstance(hdrs, dict) else None,
            body=gr.get("body"),
            streaming=gr.get("isStreamingResponse") is True,
        )
    return GatewayEvent(
        point="RESPONSE" if response is not None else "REQUEST",
        headers=headers,
        body=request["body"],
        raw_body=raw_body,
        response=response,
    )


# ---- output builders --------------------------------------------------------

def jsonrpc_error(request_id: Any, code: int, message: str, data: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build a JSON-RPC error body. ``request_id`` is echoed only if it is a string or integer."""
    error: dict[str, Any] = {"code": code, "message": message}
    if data:
        error["data"] = dict(data)
    rid = request_id if isinstance(request_id, (str, int)) and not isinstance(request_id, bool) else None
    return {"jsonrpc": "2.0", "id": rid, "error": error}


def request_passthrough(body: Mapping[str, Any]) -> dict[str, Any]:
    """Output that lets the request continue with ``body``."""
    return {"interceptorOutputVersion": OUTPUT_VERSION, "mcp": {"transformedGatewayRequest": {"body": dict(body)}}}


def short_circuit(status_code: int, body: Mapping[str, Any]) -> dict[str, Any]:
    """Output that answers the caller immediately with ``body`` and skips the target."""
    return {
        "interceptorOutputVersion": OUTPUT_VERSION,
        "mcp": {"transformedGatewayResponse": {"statusCode": status_code, "body": dict(body)}},
    }


def response_output(
    body: Any, status_code: int | None = None, headers: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Output for a RESPONSE interceptor. Status and headers are included only if given."""
    out: dict[str, Any] = {"body": body}
    if status_code is not None:
        out["statusCode"] = status_code
    if headers is not None:
        out["headers"] = dict(headers)
    return {"interceptorOutputVersion": OUTPUT_VERSION, "mcp": {"transformedGatewayResponse": out}}


# ---- guard chain --------------------------------------------------------------

@dataclass(frozen=True)
class Allow:
    """A guard lets the request continue, possibly with a changed body."""

    body: dict[str, Any]


@dataclass(frozen=True)
class Block:
    """A guard stops the request.

    Attributes:
        status: HTTP status for the short-circuit response (403 for a policy decision).
        code: JSON-RPC error code.
        message: Client-visible message. Must not contain secrets or internal detail.
        data: Client-visible extra fields (decision name, request id).
        log: Extra fields for the structured log line (identifiers and hashes only).
    """

    status: int
    code: int
    message: str
    data: Mapping[str, Any] = field(default_factory=dict)
    log: Mapping[str, Any] = field(default_factory=dict)


GuardResult = Allow | Block


@dataclass(frozen=True)
class RequestContext:
    """What a request guard sees: the parsed event and the body so far (earlier guards may have changed it)."""

    event: GatewayEvent
    body: dict[str, Any]


class RequestGuard(Protocol):
    """A REQUEST-side check or transformation."""

    def __call__(self, ctx: RequestContext) -> GuardResult:
        """Return ``Allow`` (with the body to forward) or ``Block``."""
        ...


def _failure_log(exc: Exception) -> dict[str, Any]:
    """Log fields for a failed guard. A contract error's message is a fixed string from this module, never event data."""
    fields: dict[str, Any] = {"event": "guard_error", "error_type": type(exc).__name__}
    if isinstance(exc, InterceptorContractError):
        fields["reason"] = str(exc)
    return fields


def _event_request_id(event: Any) -> Any:
    """The JSON-RPC id of the request in ``event``, or None. Never raises.

    The live Gateway refuses an interceptor answer whose JSON-RPC error has ``"id": null`` ("Received invalid
    response from interceptor", first live run), so a fail-closed answer echoes the id even when the event
    did not parse.
    """
    try:
        rid = event["mcp"]["gatewayRequest"]["body"]["id"]
    except (KeyError, TypeError, IndexError):
        return None
    return rid if isinstance(rid, (str, int)) and not isinstance(rid, bool) else None


def _block_output(block: Block, request_id: Any) -> dict[str, Any]:
    return short_circuit(block.status, jsonrpc_error(request_id, block.code, block.message, block.data))


def run_request_chain(event: Any, guards: Sequence[RequestGuard]) -> dict[str, Any]:
    """Run ``guards`` in order and return the interceptor output. Fails closed.

    A guard that raises, an event that breaks the contract, or an event that is not a REQUEST
    event produces a block response. The Gateway allows one REQUEST interceptor, so several
    guards are chained inside one Lambda.
    """
    request_id: Any = _event_request_id(event)
    try:
        parsed = parse_event(event)
        if parsed.point != "REQUEST":
            raise InterceptorContractError("request interceptor received a response event")
        body = parsed.body
        for guard in guards:
            result = guard(RequestContext(parsed, body))
            if isinstance(result, Block):
                LOG.warning("request blocked", extra={"event": "request_blocked", "reason": result.message, **dict(result.log)})
                return _block_output(result, request_id)
            body = result.body
        return request_passthrough(body)
    except Exception as exc:  # noqa: BLE001 - fail closed: any error is a block
        LOG.error("request guard failed", extra=_failure_log(exc))
        block = Block(503, CODE_UNAVAILABLE, "Request blocked: security check unavailable.", {"requestId": uuid.uuid4().hex})
        return _block_output(block, request_id)


def run_response_transform(
    event: Any, transform: Callable[[GatewayEvent, GatewayResponse], dict[str, Any]]
) -> dict[str, Any]:
    """Run a RESPONSE transform and return the interceptor output. Fails closed.

    ``transform`` returns the output built with ``response_output``. If it raises, or the
    event is not a valid RESPONSE event, the caller gets a generic 502 error and never the
    unscrubbed response.
    """
    try:
        parsed = parse_event(event)
        if parsed.response is None:
            raise InterceptorContractError("response interceptor received a request event")
        return transform(parsed, parsed.response)
    except Exception as exc:  # noqa: BLE001 - fail closed: never return the original response
        LOG.error("response guard failed", extra=_failure_log(exc))
        body = jsonrpc_error(_event_request_id(event), CODE_UNAVAILABLE, "Response withheld: security check unavailable.")
        return response_output(body, 502)


# ---- caller identity -------------------------------------------------------------

@dataclass(frozen=True)
class CallerIdentity:
    """The caller, as read from the bearer token's claims."""

    subject: str
    tenant_id: str
    scopes: frozenset[str]


def identity_from_headers(headers: Mapping[str, str], tenant_claim: str = "tenant_id") -> CallerIdentity:
    """Read the caller identity from the ``Authorization`` bearer token's claims.

    The signature is not checked here: the Gateway's inbound JWT authorizer verifies the
    token before the interceptor runs. This reads claims only. It needs
    ``passRequestHeaders: true`` on the interceptor.

    Raises:
        AuthenticationError: If the header, the claims, or the tenant value is missing or unsafe.
    """
    value = headers.get("authorization", "")
    parts = value.split(" ")
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise AuthenticationError("authentication failed")
    try:
        segment = parts[1].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
        subject, tenant = claims.get("sub"), claims.get(tenant_claim)
        if not isinstance(claims, dict) or not isinstance(subject, str) or not subject or not isinstance(tenant, str):
            raise ValueError("claims")
        validate_value("tenant", tenant)
    except Exception:  # noqa: BLE001 - any parse problem is an authentication failure, without detail
        raise AuthenticationError("authentication failed") from None
    raw_scope = claims.get("scope")
    scopes = frozenset(raw_scope.split()) if isinstance(raw_scope, str) else frozenset()
    return CallerIdentity(subject=subject, tenant_id=tenant, scopes=scopes)


def bind_identity(tool_name: str, arguments: Mapping[str, Any], identity: CallerIdentity) -> dict[str, Any]:
    """Return a copy of ``arguments`` with the tenant (and, for workflows, the requester) set from the token.

    Any value the caller sent for these fields is overwritten. For Step Functions connector
    tools named ``<target>___StartExecution``, the fields go inside the JSON string ``input``.
    The policy engine's tenant rule needs ``tenantId`` in the tool input.

    Raises:
        InterceptorContractError: If a ``StartExecution`` input is not a JSON object string.
    """
    bound = dict(arguments)
    if tool_name.endswith("___StartExecution"):
        raw = bound.get("input", "{}")
        try:
            payload = json.loads(raw) if isinstance(raw, str) else None
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            raise InterceptorContractError("StartExecution input must be a JSON object string")
        payload["tenantId"] = identity.tenant_id
        payload["requesterSub"] = identity.subject
        bound["input"] = json.dumps(payload, separators=(",", ":"))
    else:
        bound["tenantId"] = identity.tenant_id
    return bound
