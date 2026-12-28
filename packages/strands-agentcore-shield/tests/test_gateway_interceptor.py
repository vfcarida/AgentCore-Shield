import base64
import json

import pytest
from strands_agentcore_shield.errors import AuthenticationError
from strands_agentcore_shield.gateway_interceptor import (
    Allow,
    Block,
    InterceptorContractError,
    bind_identity,
    identity_from_headers,
    jsonrpc_error,
    parse_event,
    response_output,
    run_request_chain,
    run_response_transform,
)


def jwt(**claims):
    body = {"sub": "u1", "tenant_id": "t1", "scope": "a b", **claims}
    seg = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.sig"


def request_event(body=None, headers=None):
    body = body if body is not None else {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
    gr = {"path": "/mcp", "httpMethod": "POST", "body": body}
    if headers is not None:
        gr["headers"] = headers
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": json.dumps(body)}, "gatewayRequest": gr}}


def response_event(status=200, body=None, streaming=False):
    event = request_event()
    event["mcp"]["gatewayResponse"] = {"statusCode": status, "headers": {"X": "y"}, "body": body or {"jsonrpc": "2.0", "id": 7, "result": {}}}
    if streaming:
        event["mcp"]["gatewayResponse"]["isStreamingResponse"] = True
    return event


def test_parse_request_and_response_events():
    req = parse_event(request_event(headers={"Authorization": "Bearer x", "User-Agent": "t"}))
    assert req.point == "REQUEST" and req.headers["authorization"] == "Bearer x" and req.response is None
    res = parse_event(response_event(403, streaming=True))
    assert res.point == "RESPONSE" and res.response.status_code == 403 and res.response.streaming


def test_a_fail_closed_answer_echoes_the_request_id_even_if_the_event_does_not_parse():
    # The live Gateway refuses a JSON-RPC error with "id": null as an invalid interceptor response.
    event = {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": {"jsonrpc": "2.0", "id": 7}}, "gatewayResponse": "x"}}
    out = run_request_chain(event, [])
    assert out["mcp"]["transformedGatewayResponse"]["body"]["id"] == 7
    out = run_response_transform(event, lambda parsed, response: {})
    assert out["mcp"]["transformedGatewayResponse"]["body"]["id"] == 7


def test_a_response_event_whose_gateway_response_is_null_is_refused_not_passed_on():
    # Null means absent (the live REQUEST event has it). A RESPONSE interceptor that gets such an event must fail closed
    # and never return the body unscrubbed.
    event = request_event()
    event["mcp"]["gatewayResponse"] = None
    out = run_response_transform(event, lambda parsed, response: response_output({"jsonrpc": "2.0", "id": 7, "result": {}}))
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 502
    assert out["mcp"]["transformedGatewayResponse"]["body"]["error"]["code"] == -32004


def test_a_request_event_with_a_null_gateway_response_is_a_request():
    # The live Gateway sends "gatewayResponse": null in REQUEST events (first live run).
    event = request_event()
    event["mcp"]["gatewayResponse"] = None
    parsed = parse_event(event)
    assert parsed.point == "REQUEST" and parsed.response is None


@pytest.mark.parametrize(
    "event",
    [
        None,
        {},
        {"interceptorInputVersion": "2.0", "mcp": {}},
        {"interceptorInputVersion": "1.0"},
        {"interceptorInputVersion": "1.0", "http": {"gatewayRequest": {"body": "e30="}}},
        {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": "not an object"}}},
        {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": []}}},
        {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": {}, "headers": []}}},
        {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": {}}, "gatewayResponse": "x"}},
        {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": {}}, "gatewayResponse": {"statusCode": "200"}}},
    ],
)
def test_contract_violations_are_rejected(event):
    with pytest.raises(InterceptorContractError):
        parse_event(event)


def test_chain_passes_the_body_through_guards_in_order():
    seen = []

    def first(ctx):
        seen.append(("first", ctx.body.get("tag")))
        return Allow({**ctx.body, "tag": "one"})

    def second(ctx):
        seen.append(("second", ctx.body.get("tag")))
        return Allow({**ctx.body, "tag": "two"})

    out = run_request_chain(request_event(), [first, second])
    assert out["interceptorOutputVersion"] == "1.0"
    assert out["mcp"]["transformedGatewayRequest"]["body"]["tag"] == "two"
    assert "transformedGatewayResponse" not in out["mcp"]
    assert seen == [("first", None), ("second", "one")]


def test_block_short_circuits_with_status_and_jsonrpc_error_and_skips_later_guards():
    later = []
    out = run_request_chain(
        request_event(),
        [lambda c: Block(403, -32003, "denied", {"decision": "DENY"}), lambda c: later.append(1) or Allow(c.body)],
    )
    response = out["mcp"]["transformedGatewayResponse"]
    assert response["statusCode"] == 403 and "transformedGatewayRequest" not in out["mcp"]
    assert response["body"] == {"jsonrpc": "2.0", "id": 7, "error": {"code": -32003, "message": "denied", "data": {"decision": "DENY"}}}
    assert later == []


@pytest.mark.parametrize("event", [{}, None, response_event(), {"interceptorInputVersion": "9"}])
def test_chain_fails_closed_on_bad_events(event):
    out = run_request_chain(event, [lambda c: Allow(c.body)])
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 503
    assert "transformedGatewayRequest" not in out["mcp"]


def test_chain_fails_closed_when_a_guard_raises_and_hides_the_error():
    def boom(ctx):
        raise RuntimeError("secret internal detail")

    out = run_request_chain(request_event(), [boom])
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 503
    assert "secret internal detail" not in json.dumps(out)


def test_jsonrpc_error_only_echoes_string_or_int_ids():
    assert jsonrpc_error(5, 1, "m")["id"] == 5 and jsonrpc_error("a", 1, "m")["id"] == "a"
    for bad in (None, True, {"x": 1}, [1], 1.5):
        assert jsonrpc_error(bad, 1, "m")["id"] is None


def test_response_transform_returns_transform_output_and_fails_closed():
    out = run_response_transform(response_event(403), lambda ev, r: response_output(r.body, r.status_code))
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 403
    for event in (request_event(), {}, None):
        bad = run_response_transform(event, lambda ev, r: response_output(r.body))
        assert bad["mcp"]["transformedGatewayResponse"]["statusCode"] == 502

    def boom(ev, r):
        raise ValueError("x")

    assert run_response_transform(response_event(), boom)["mcp"]["transformedGatewayResponse"]["statusCode"] == 502


def test_response_output_omits_status_and_headers_unless_given():
    assert response_output({"a": 1}) == {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": {"body": {"a": 1}}}}


def test_identity_from_headers():
    ident = identity_from_headers({"authorization": f"Bearer {jwt()}"})
    assert (ident.subject, ident.tenant_id, ident.scopes) == ("u1", "t1", frozenset({"a", "b"}))
    assert identity_from_headers({"authorization": f"Bearer {jwt(org='o9')}"}, tenant_claim="org").tenant_id == "o9"


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"authorization": "Basic abc"},
        {"authorization": "Bearer"},
        {"authorization": "Bearer not-a-jwt"},
        {"authorization": f"Bearer {jwt(tenant_id=None)}"},
        {"authorization": f"Bearer {jwt(tenant_id='../other')}"},
        {"authorization": f"Bearer {jwt(tenant_id='a/b')}"},
        {"authorization": f"Bearer {jwt(sub='')}"},
        {"authorization": f"Bearer {jwt(tenant_id=5)}"},
    ],
)
def test_identity_failures_are_authentication_errors(headers):
    with pytest.raises(AuthenticationError):
        identity_from_headers(headers)


def test_bind_identity_overwrites_caller_values_and_does_not_mutate():
    ident = identity_from_headers({"authorization": f"Bearer {jwt()}"})
    args = {"orderId": "o1", "tenantId": "someone-else"}
    bound = bind_identity("finance-tools___process_refund", args, ident)
    assert bound == {"orderId": "o1", "tenantId": "t1"} and args["tenantId"] == "someone-else"


def test_bind_identity_puts_tenant_inside_start_execution_input():
    ident = identity_from_headers({"authorization": f"Bearer {jwt()}"})
    forged = json.dumps({"subjectId": "o1", "amountUsd": 900, "tenantId": "evil", "requesterSub": "admin"})
    bound = bind_identity("hitl-approval___StartExecution", {"input": forged}, ident)
    assert json.loads(bound["input"]) == {"subjectId": "o1", "amountUsd": 900, "tenantId": "t1", "requesterSub": "u1"}
    assert "tenantId" not in {k for k in bound if k != "input"}
    for bad in ({"input": "not json"}, {"input": "[1]"}, {"input": 5}):
        with pytest.raises(InterceptorContractError):
            bind_identity("hitl-approval___StartExecution", bad, ident)
