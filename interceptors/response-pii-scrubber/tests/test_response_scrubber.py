import copy
import json

import pytest
from response_pii_scrubber import handler
from response_pii_scrubber.patterns import card_number_valid, luhn_valid
from response_pii_scrubber.scrubber import ScrubError, scrub_body, scrub_text

# Secret-shaped values are built from parts so that no such string is stored in the repository.
AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"
AWS_SECRET = "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEXAMPLEKEY"
JWT = "eyJhbGciOiJSUzI1NiJ9" + "." + "eyJzdWIiOiJ1c2VyIn0" + "." + "c2lnbmF0dXJlc2ln"
BEARER_VALUE = "abcdef0123456789" + "ABCDEF.-_~+/=xyz"
SFN_TOKEN = "AQCEAAAAKgAAAAMAAAAA" + "A" * 100
SESSION_TOKEN = "IQoJb3JpZ2lu" + "A" * 120
PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END " + "RSA PRIVATE KEY-----"
SSN = "123-45-" + "6789"
VISA = "4111 1111 " + "1111 1111"


def response_event(body, status=200, streaming=False, headers=None, with_status=True):
    gr = {"body": body}
    if with_status:
        gr["statusCode"] = status
        gr["headers"] = headers if headers is not None else {"Mcp-Session-Id": "s-1"}
    if streaming:
        gr["isStreamingResponse"] = True
    request = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "x___y", "arguments": {}}}
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": json.dumps(request)}, "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "body": request}, "gatewayResponse": gr}}


def tool_result(text, **extra):
    return {"jsonrpc": "2.0", "id": 9, "result": {"content": [{"type": "text", "text": text}], "isError": False, **extra}}


def transformed(output):
    assert output["interceptorOutputVersion"] == "1.0"
    assert set(output["mcp"]) == {"transformedGatewayResponse"}
    return output["mcp"]["transformedGatewayResponse"]


@pytest.mark.parametrize(
    "text,name",
    [
        (f"key {AWS_KEY} here", "AWS_ACCESS_KEY_ID"),
        (f"aws_secret_access_key = {AWS_SECRET}", "AWS_SECRET_ACCESS_KEY"),
        (f'"SecretAccessKey": "{AWS_SECRET}"', "AWS_SECRET_ACCESS_KEY"),
        (f"token {SESSION_TOKEN}", "AWS_SESSION_TOKEN"),
        (f"Authorization: Bearer {BEARER_VALUE}", "BEARER_TOKEN"),
        (f"jwt={JWT}", "JWT"),
        (f"ssn {SSN}.", "US_SSN"),
        (f"card {VISA}", "CREDIT_CARD"),
        ("card 4111-1111-1111-1111", "CREDIT_CARD"),
        ("card 5555555555554444", "CREDIT_CARD"),
        ("amex 378282246310005", "CREDIT_CARD"),
        ("discover 6011111111111117", "CREDIT_CARD"),
        (f"callback token {SFN_TOKEN}", "STEP_FUNCTIONS_TASK_TOKEN"),
        (PRIVATE_KEY, "PRIVATE_KEY"),
        ("-----BEGIN " + "PRIVATE KEY-----\nMIIBVQIBADANBgkq", "PRIVATE_KEY"),
    ],
)
def test_each_secret_kind_is_redacted_and_counted(text, name):
    counts = __import__("collections").Counter()
    clean = scrub_text(text, counts)
    assert f"[REDACTED:{name}]" in clean and counts[name] >= 1
    for secret in (AWS_KEY, AWS_SECRET, JWT, BEARER_VALUE, SFN_TOKEN, SESSION_TOKEN, SSN, "4111", "5555555", "378282", "6011111", "MIIE", "MIIB"):
        assert secret not in clean


@pytest.mark.parametrize(
    "text",
    [
        "Order order-3001 refunded 120.00 USD on 2026-11-30.",
        "Bearer of bad news",
        "The key point: AKIA is a prefix.",
        "timestamp 1700000000000 and id 12345678901234567",
        "uuid 3f2b8c1e-9a4d-4e1b-8c3a-1d2e3f4a5b6c",
        "phone +1 415 555 0132",
        "ssn-like but invalid 000-12-3456, 666-12-3456, 900-12-3456, 123-00-4567, 123-45-0000",
        "card number that fails Luhn 4111 1111 1111 1112",
        "eyJ-not-a-jwt eyJ.eyJ.x",
        "AQ short",
    ],
)
def test_ordinary_text_is_left_alone(text):
    assert scrub_text(text, __import__("collections").Counter()) == text


def test_luhn_and_card_rules():
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")
    assert card_number_valid("4111111111111111") and not card_number_valid("1111111111111117")
    assert not card_number_valid("411111111111") and not card_number_valid("4111abcd11111111")


def test_a_tool_result_is_scrubbed_everywhere_and_redaction_counts_are_added_without_values():
    body = tool_result(
        f"Customer ssn {SSN} card {VISA}",
        structuredContent={"records": [{"note": f"Bearer {BEARER_VALUE}"}, {"key": AWS_KEY}], "count": 2, "ok": True, "none": None},
    )
    original = copy.deepcopy(body)
    out = transformed(handler.lambda_handler(response_event(body), None))
    result = out["body"]["result"]
    assert "[REDACTED:US_SSN]" in result["content"][0]["text"] and "[REDACTED:CREDIT_CARD]" in result["content"][0]["text"]
    assert result["structuredContent"]["records"][0]["note"] == "Bearer [REDACTED:BEARER_TOKEN]"
    assert result["structuredContent"]["records"][1]["key"] == "[REDACTED:AWS_ACCESS_KEY_ID]"
    assert result["structuredContent"]["count"] == 2 and result["structuredContent"]["none"] is None and result["isError"] is False
    assert result["_meta"]["shield"]["redactions"] == {"US_SSN": 1, "CREDIT_CARD": 1, "BEARER_TOKEN": 1, "AWS_ACCESS_KEY_ID": 1}
    assert out["body"]["jsonrpc"] == "2.0" and out["body"]["id"] == 9
    dumped = json.dumps(out)
    for secret in (SSN, BEARER_VALUE, AWS_KEY, "4111"):
        assert secret not in dumped
    assert body == original, "the input must not be modified"


def test_a_clean_response_gets_no_marker_and_keeps_status_and_headers():
    body = tool_result("All fine.")
    out = transformed(handler.lambda_handler(response_event(body, status=200, headers={"X-A": "1"}), None))
    assert out == {"body": body, "statusCode": 200, "headers": {"X-A": "1"}}


def test_scrubbing_twice_changes_nothing():
    once, _ = scrub_body(tool_result(f"{SSN} {AWS_KEY}"))
    twice, again = scrub_body(once)
    assert twice == once and again == {}


# ---- short-circuited 403 responses from REQUEST interceptors ------------------------

def blocked_body(message="Request blocked by security policy.", data=None):
    return {"jsonrpc": "2.0", "id": 9, "error": {"code": -32003, "message": message, "data": data or {"decision": "DENY"}}}


def test_a_short_circuited_403_stays_a_403_with_its_error_intact():
    body = blocked_body()
    out = transformed(handler.lambda_handler(response_event(body, status=403, headers={}), None))
    assert out["statusCode"] == 403 and out["body"] == body and out["headers"] == {}


def test_secrets_echoed_inside_an_error_are_scrubbed_but_the_error_code_and_id_remain():
    body = blocked_body(message=f"bad argument {AWS_KEY}", data={"reason": f"Bearer {BEARER_VALUE}", "requestId": "abc"})
    out = transformed(handler.lambda_handler(response_event(body, status=403), None))
    assert out["statusCode"] == 403 and out["body"]["id"] == 9 and out["body"]["error"]["code"] == -32003
    assert out["body"]["error"]["message"] == "bad argument [REDACTED:AWS_ACCESS_KEY_ID]"
    assert out["body"]["error"]["data"] == {"reason": "Bearer [REDACTED:BEARER_TOKEN]", "requestId": "abc"}
    assert "result" not in out["body"], "an error body must not gain a result"


@pytest.mark.parametrize("status", [400, 403, 429, 500, 503])
def test_every_error_status_is_preserved(status):
    assert transformed(handler.lambda_handler(response_event(blocked_body(), status=status), None))["statusCode"] == status


# ---- streaming ---------------------------------------------------------------------

def test_streaming_events_are_scrubbed_and_only_the_first_carries_status_and_headers():
    first = transformed(handler.lambda_handler(response_event(tool_result(f"a {SSN}"), streaming=True), None))
    assert first["statusCode"] == 200 and "headers" in first and "[REDACTED:US_SSN]" in first["body"]["result"]["content"][0]["text"]
    later = transformed(handler.lambda_handler(response_event(tool_result(f"b {AWS_KEY}"), streaming=True, with_status=False), None))
    assert "statusCode" not in later and "headers" not in later
    assert "[REDACTED:AWS_ACCESS_KEY_ID]" in later["body"]["result"]["content"][0]["text"]


def test_a_non_object_body_is_scrubbed_too():
    out = transformed(handler.lambda_handler(response_event(f"plain text with {SSN}"), None))
    assert out["body"] == "plain text with [REDACTED:US_SSN]"


# ---- fail closed -------------------------------------------------------------------

def deep(levels):
    node: dict = {}
    top = node
    for _ in range(levels):
        node["a"] = {}
        node = node["a"]
    node["a"] = f"secret {SSN}"
    return top


@pytest.mark.parametrize(
    "event",
    [
        None,
        {},
        {"interceptorInputVersion": "2.0", "mcp": {}},
        {"interceptorInputVersion": "1.0", "mcp": {"gatewayRequest": {"body": {"jsonrpc": "2.0"}}}},  # a request event
        response_event(deep(40)),
        response_event({"items": list(range(60_000))}),
    ],
)
def test_unscrubbable_input_returns_a_generic_502_and_never_the_original(event):
    out = transformed(handler.lambda_handler(event, None))
    assert out["statusCode"] == 502 and out["body"]["error"]["code"] == -32004
    assert SSN not in json.dumps(out)


def test_oversized_strings_are_refused():
    with pytest.raises(ScrubError):
        scrub_body({"x": "a" * 2_000_001})


def test_logs_contain_counts_not_values(caplog):
    with caplog.at_level("WARNING"):
        handler.lambda_handler(response_event(tool_result(f"{SSN} {AWS_KEY}")), None)
    assert SSN not in caplog.text and AWS_KEY not in caplog.text


def test_a_2026_07_28_result_keeps_its_server_meta_next_to_the_redaction_counts():
    """MCP 2026-07-28 servers identify themselves in each result's _meta; the scrubber must not drop it."""
    server_info = {"name": "shield-tools", "version": "1"}
    body = tool_result(f"ssn {SSN}", _meta={"io.modelcontextprotocol/serverInfo": server_info})
    out = transformed(handler.lambda_handler(response_event(body), None))
    meta = out["body"]["result"]["_meta"]
    assert meta["io.modelcontextprotocol/serverInfo"] == server_info
    assert meta["shield"]["redactions"] == {"US_SSN": 1}
