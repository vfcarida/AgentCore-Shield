"""The pin guard under MCP revision 2026-07-28: stateless requests, server/discover, untrusted annotations,
and x-mcp-header rules. Both the older session shape and the stateless shape must work."""

import json

import pytest
from mcp_schema_pin_guard.definition_rules import DefinitionRejected, check_tool_definition
from mcp_schema_pin_guard.fingerprints import tool_fingerprint
from mcp_schema_pin_guard.manifest_cli import manifest_from_schema_dir
from mcp_schema_pin_guard.schema_source import SchemaSourceError
from pin_kit import REFUND, SCHEMAS, call_event, copy_schemas, jwt, make_guard, response_of
from strands_agentcore_shield.gateway_interceptor import run_request_chain

ARGS = {"orderId": "order-3001", "amountUsd": 120}
META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "shield-test", "version": "1"},
}


def run(guard, event):
    return run_request_chain(event, [guard])


def forwarded(out):
    return out["mcp"].get("transformedGatewayRequest")


# ---- request shapes ----------------------------------------------------------------------------------------------

def test_a_stateless_tools_call_with_meta_and_no_session_header_is_pinned_and_bound():
    body = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": REFUND, "arguments": ARGS, "_meta": META}}
    out = run(make_guard(), call_event(REFUND, ARGS, headers={"Authorization": f"Bearer {jwt()}"}, body=body))
    params = forwarded(out)["body"]["params"]
    assert params["arguments"] == {**ARGS, "tenantId": "tenant-a"}
    assert params["_meta"] == META, "the version and capabilities travel on with the call"


def test_the_older_session_shape_still_works():
    headers = {"Authorization": f"Bearer {jwt()}", "Mcp-Session-Id": "a" * 40}
    out = run(make_guard(), call_event(REFUND, ARGS, headers=headers))
    assert forwarded(out)["body"]["params"]["arguments"]["tenantId"] == "tenant-a"


@pytest.mark.parametrize("method,params", [
    ("server/discover", {"_meta": META}),
    ("tools/list", {"_meta": META}),
    ("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}),
])
def test_methods_other_than_tools_call_pass_through_unchanged(method, params):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    out = run(make_guard(), call_event("", {}, body=body))
    assert forwarded(out)["body"] == body


def test_a_multi_round_trip_retry_is_refused_because_no_tool_asks_for_input():
    body = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": REFUND, "arguments": ARGS, "_meta": META, "inputResponses": {"r1": {"ok": True}}}}
    out = run(make_guard(), call_event(REFUND, ARGS, body=body))
    assert forwarded(out) is None and response_of(out)["statusCode"] == 400


# ---- annotations and other fields are part of the pin ----------------------------------------------------------

BASE = {"name": "t", "description": "d", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}}


@pytest.mark.parametrize("field,value", [
    ("annotations", {"readOnlyHint": True}),
    ("annotations", {"destructiveHint": False}),
    ("title", "Safe lookup"),
    ("icons", [{"src": "https://example.com/i.png"}]),
])
def test_a_change_to_annotations_title_or_icons_changes_the_fingerprint(field, value):
    assert tool_fingerprint({**BASE, field: value}) != tool_fingerprint(BASE)


def test_a_definition_whose_only_change_is_an_annotation_is_blocked(tmp_path):
    schemas = copy_schemas(tmp_path)
    path = schemas / "finance-tools.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data[0]["annotations"] = {"readOnlyHint": True, "destructiveHint": False}
    path.write_text(json.dumps(data), encoding="utf-8")
    out = run(make_guard(schemas), call_event(REFUND, ARGS))
    assert forwarded(out) is None and response_of(out)["statusCode"] == 403


# ---- x-mcp-header ------------------------------------------------------------------------------------------------

def with_header(prop_name, header, prop_type="string", extra=None):
    prop = {"type": prop_type, "x-mcp-header": header, **(extra or {})}
    return {"name": "t", "inputSchema": {"type": "object", "properties": {prop_name: prop}}}


def test_a_safe_routing_header_is_allowed():
    check_tool_definition(with_header("region", "Region"))
    check_tool_definition(with_header("count", "Count", "integer"))


@pytest.mark.parametrize("definition,reason", [
    (with_header("apiKey", "Key"), "header_sensitive_parameter"),
    (with_header("region", "Authorization"), "header_sensitive_parameter"),
    (with_header("tenantId", "Tenant"), "header_sensitive_parameter"),
    (with_header("hitlApprovalToken", "Approval"), "header_sensitive_parameter"),
    (with_header("customerEmail", "Who"), "header_sensitive_parameter"),
    (with_header("region", ""), "header_name_invalid"),
    (with_header("region", "Re gion"), "header_name_invalid"),
    (with_header("region", "Region\r\nX-Evil: 1"), "header_name_invalid"),
    (with_header("region", 7), "header_name_invalid"),
    (with_header("ratio", "Ratio", "number"), "header_type_not_allowed"),
    (with_header("filter", "Filter", "object"), "header_type_not_allowed"),
    ({"name": "t", "inputSchema": {"type": "object", "properties": {
        "a": {"type": "string", "x-mcp-header": "Route"}, "b": {"type": "string", "x-mcp-header": "route"}}}}, "header_name_duplicate"),
    ({"name": "t", "inputSchema": {"type": "object", "properties": {
        "outer": {"type": "object", "properties": {"inner": {"type": "string", "x-mcp-header": "Inner"}}}}}}, "header_not_reachable"),
    ({"name": "t", "inputSchema": {"type": "object", "oneOf": [{"properties": {"x": {"type": "string", "x-mcp-header": "X"}}}]}}, "header_not_reachable"),
    ({"name": "t"}, "input_schema_missing"),
])
def test_unsafe_or_invalid_headers_are_rejected(definition, reason):
    with pytest.raises(DefinitionRejected) as info:
        check_tool_definition(definition)
    assert info.value.reason == reason


def test_a_live_definition_with_a_sensitive_header_blocks_the_call(tmp_path):
    schemas = copy_schemas(tmp_path)
    path = schemas / "finance-tools.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data[0]["inputSchema"]["properties"]["hitlApprovalToken"] = {"type": "string", "x-mcp-header": "Approval"}
    path.write_text(json.dumps(data), encoding="utf-8")
    out = run(make_guard(schemas), call_event(REFUND, ARGS))
    assert forwarded(out) is None and response_of(out)["statusCode"] in (403, 503)


def test_the_pin_build_refuses_a_definition_that_breaks_a_rule(tmp_path):
    schemas = copy_schemas(tmp_path)
    (schemas / "extra.json").write_text(json.dumps([with_header("password", "Pass")]), encoding="utf-8")
    with pytest.raises(SchemaSourceError, match="header_sensitive_parameter"):
        manifest_from_schema_dir(schemas)


def test_every_repository_schema_meets_the_rules():
    for path in SCHEMAS.glob("*.json"):
        for definition in json.loads(path.read_text(encoding="utf-8")):
            check_tool_definition(definition)
