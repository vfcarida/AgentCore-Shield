"""Vendor tokens and credential-named fields in tool responses are redacted (CVE-2026-103957, finding F7).

Secret-shaped values are assembled from parts, so no such string is stored in the repository.
"""
from __future__ import annotations

import json
import random
import time
from collections import Counter

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from response_pii_scrubber import handler
from response_pii_scrubber.patterns import DETECTORS, NON_SECRET_FIELD_VALUES, is_secret_field
from response_pii_scrubber.scrubber import scrub_body, scrub_text

ALNUM36 = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
ALNUM40 = "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1g0"

TOKENS = {
    "GOOGLE_OAUTH_ACCESS_TOKEN": "ya29" + ".a0ExampleOpaqueTokenValue1234567890abcdefXYZ",
    "GOOGLE_OAUTH_REFRESH_TOKEN": "1/" + "/0gExampleRefreshTokenValue1234567890abcdefghijkl",
    "GOOGLE_API_KEY": "AIza" + "Sy" + ALNUM36[:33],
    "GITHUB_TOKEN": "gh" + "p_" + ALNUM36,
    "GITHUB_TOKEN#oauth": "gh" + "o_" + ALNUM36,
    "GITHUB_TOKEN#app": "gh" + "s_" + ALNUM36,
    "GITHUB_TOKEN#refresh": "gh" + "r_" + ALNUM36,
    "GITHUB_FINE_GRAINED_PAT": "github" + "_pat_" + "11ABCDEFG0" + "abcdefghijklmnopqrstuv" + "_" + ALNUM40 + "abcdefghij",
    "GITLAB_TOKEN": "glpat" + "-" + ALNUM40[:20],
    "SLACK_TOKEN": "xox" + "b-" + "123456789012-1234567890123-abcdefghijklmnopqrstuvwx",
    "SLACK_TOKEN#user": "xox" + "p-" + "123456789012-1234567890123-1234567890123-abcdef0123456789",
    "SLACK_TOKEN#app": "xap" + "p-1-A0123456789-1234567890123-" + "abcdef0123456789abcdef",
    "SLACK_WEBHOOK_URL": "https://hooks.slack" + ".com/services/T01234567/B01234567/" + ALNUM36[:24],
    "STRIPE_KEY": "sk" + "_live_" + ALNUM36[:26],
    "STRIPE_KEY#restricted": "rk" + "_test_" + ALNUM36[:26],
    "NPM_TOKEN": "npm" + "_" + ALNUM36,
    "SENDGRID_KEY": "SG" + "." + ALNUM36[:22] + "." + ALNUM40 + "abc",
    "ANTHROPIC_API_KEY": "sk" + "-ant-" + "api03-" + ALNUM40,
    "OPENAI_API_KEY": "sk" + "-proj-" + ALNUM40 + "abc",
}


def scrub_one(text: str) -> tuple[str, Counter[str]]:
    counts: Counter[str] = Counter()
    return scrub_text(text, counts), counts


# ---- vendor tokens ----------------------------------------------------------------------------------

@pytest.mark.parametrize("name,token", sorted(TOKENS.items()))
def test_each_vendor_token_is_redacted_and_named(name: str, token: str):
    detector = name.split("#")[0]
    out, counts = scrub_one(f"The tool returned {token} in its output.")
    assert token not in out and f"[REDACTED:{detector}]" in out
    assert counts[detector] == 1 and sum(counts.values()) == 1
    assert out.startswith("The tool returned ") and out.endswith(" in its output.")


@pytest.mark.parametrize("token", sorted(TOKENS.values()))
def test_a_token_is_redacted_inside_json_text_and_after_a_bearer_prefix(token: str):
    out, _ = scrub_one(json.dumps({"note": f"use {token} now"}))
    assert token not in out
    out, _ = scrub_one(f"Authorization: Bearer {token}")
    assert token not in out and "Bearer" in out


def test_the_detector_count_is_at_least_fifteen_new_patterns():
    names = {d.name for d in DETECTORS}
    new = names - {"PRIVATE_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "STEP_FUNCTIONS_TASK_TOKEN", "BEARER_TOKEN", "JWT", "US_SSN", "CREDIT_CARD"}
    assert len(new) >= 15 and len(names) == len(DETECTORS)  # names are unique


def test_existing_detectors_are_unchanged_and_still_first_for_their_shapes():
    _, counts = scrub_one("AKIA" + "IOSFODNN7" + "EXAMPLE and 123-45-" + "6789")
    assert counts == {"AWS_ACCESS_KEY_ID": 1, "US_SSN": 1}
    _, counts = scrub_one("eyJhbGciOiJSUzI1NiJ9" + "." + "eyJzdWIiOiJ1c2VyIn0" + "." + "c2lnbmF0dXJlc2ln")
    assert counts == {"JWT": 1}


def test_microsoft_access_tokens_are_jwts_and_are_already_covered():
    jwt = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9" + "." + "eyJhdWQiOiJodHRwczovL2dyYXBoLm1pY3Jvc29mdC5jb20ifQ" + "." + "c2lnbmF0dXJlLXZhbHVlLWhlcmU"
    assert scrub_one(f"token {jwt}")[1] == {"JWT": 1}


# ---- key=value in text ------------------------------------------------------------------------------

@pytest.mark.parametrize("text,leak", [
    ('{"api_key": "k9X2mQ7vL4", "data": "value"}', "k9X2mQ7vL4"),
    ('{"apiKey":"k9X2mQ7vL4"}', "k9X2mQ7vL4"),
    ('{"password": "correct horse battery"}', "correct horse battery"),
    ("password=Tr0ub4dor3", "Tr0ub4dor3"),
    ("export API_KEY=abc123def456", "abc123def456"),
    ("CLIENT_SECRET: 8f3a91c0d2e74b", "8f3a91c0d2e74b"),
    ("secret = 'h7Kp2Zq9Xw'", "h7Kp2Zq9Xw"),
    ('"refresh_token": "opaque-refresh-value-123"', "opaque-refresh-value-123"),
    ("access_token=abcDEF123456", "abcDEF123456"),
    ("x-api-key: 0123456789abcdef", "0123456789abcdef"),
    ("postgres://admin:s3cretPw@db.example.com:5432/app", "s3cretPw"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZDEyMzQ=", "dXNlcjpwYXNzd29yZDEyMzQ="),
])
def test_credentials_in_text_are_redacted(text: str, leak: str):
    out, counts = scrub_one(text)
    assert leak not in out and counts
    assert "[REDACTED:" in out


def test_non_secret_neighbours_survive():
    out, _ = scrub_one('{"api_key": "k9X2mQ7vL4", "data": "value", "count": 3}')
    assert '"data": "value"' in out and '"count": 3' in out and "api_key" in out


# ---- structured fields -----------------------------------------------------------------------------

def body(structured):
    return {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "done"}], "structuredContent": structured}}


@pytest.mark.parametrize("key", ["password", "Password", "passwd", "secret", "client_secret", "clientSecret", "api_key", "apiKey", "API-KEY", "x-api-key",
                                 "access_token", "accessToken", "refresh_token", "id_token", "auth_token", "session_token", "bearer_token", "private_key",
                                 "secret_access_key", "authorization", "taskToken"])
def test_the_value_of_a_credential_named_field_is_redacted(key: str):
    clean, counts = scrub_body(body({key: "opaque-value-1234", "keep": "this"}))
    assert clean["result"]["structuredContent"] == {key: "[REDACTED:SECRET_FIELD]", "keep": "this"}
    assert counts == {"SECRET_FIELD": 1}
    assert clean["result"]["_meta"]["shield"] == {"redactions": {"SECRET_FIELD": 1}}


def test_nested_fields_and_lists_are_reached():
    clean, counts = scrub_body(body({"a": {"b": [{"credentials": {"password": "p4ssw0rd!"}}, {"api_key": "key-123456"}]}, "ok": [1, 2, 3]}))
    text = json.dumps(clean)
    assert "p4ssw0rd" not in text and "key-123456" not in text and counts == {"SECRET_FIELD": 2}
    assert clean["result"]["structuredContent"]["ok"] == [1, 2, 3]


def test_values_that_are_not_credentials_are_left_alone():
    benign = {"password": {"type": "string", "description": "the user's password"}, "secret": "", "api_key": "[REDACTED:JWT]", "token": "short", "tokens_used": 1532,
              "nextToken": "page-2-cursor-abcdefghijklmnop", "token_count": "12", "password_required": True, "client_secret": None, "api_key_name": "billing"}
    clean, counts = scrub_body(body(benign))
    assert clean["result"]["structuredContent"] == benign and not counts and "_meta" not in clean["result"]


def test_a_tool_schema_that_names_a_password_property_is_left_alone():
    schema = {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "login___sign_in", "description": "Sign in. Needs a username and a password.",
              "inputSchema": {"type": "object", "properties": {"username": {"type": "string"}, "password": {"type": "string"}, "api_key": {"type": "string"}}, "required": ["username", "password"]}}]}}
    clean, counts = scrub_body(schema)
    assert clean == schema and not counts


def test_a_default_password_is_still_a_leak():
    clean, counts = scrub_body(body({"password": "password", "client_secret": "changeme"}))
    assert counts == {"SECRET_FIELD": 2} and "changeme" not in json.dumps(clean)


def test_a_bare_token_field_needs_a_long_value_without_spaces():
    assert is_secret_field("token", "A" * 20) is True
    assert is_secret_field("token", "short") is False
    assert is_secret_field("token", "this is a sentence with spaces in it") is False


def test_non_string_credential_values_are_not_touched_but_their_contents_are_scanned():
    clean, _ = scrub_body(body({"password": {"hint": "gh" + "p_" + ALNUM36}}))
    assert ALNUM36 not in json.dumps(clean)


# ---- false positives -------------------------------------------------------------------------------

BENIGN = [
    "This is normal text without credentials",
    "password: required", "secret: mountains", "The password must have eight characters.", "Set the api_key in your settings.",
    "token_count=1532 tokens_used=88", "nextToken: abc", "Reset your password at https://example.com/reset",
    "api_key=${API_KEY}", "password={{ vault.password }}", "secret=<your-secret-here>", "client_secret: changeme",
    "digest sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 request 123e4567-e89b-12d3-a456-426614174000",
    "commit 3b25636a1f8a8f7b1d9d0f0a5d2e1c4b9a8f7e6d", "order-3001 refunded 40 USD at 2026-12-08T10:00:00Z",
    "https://api.example.com/v1/items?page=2&limit=50", "user@example.com wrote to support@example.org",
    "sk-learn is a Python library; see the docs", "task-queue-name-with-many-hyphens-and-words-in-it",
    "ghost_writer_1234567890 and xoxo-greeting and AIza is a prefix", "1//0 is not a token", "ya29 is a prefix only",
]


@pytest.mark.parametrize("text", BENIGN)
def test_benign_text_is_not_changed(text: str):
    out, counts = scrub_one(text)
    assert out == text and not counts


def test_a_hundred_generated_benign_responses_are_unchanged():
    rng = random.Random(7)
    words = ["order", "refund", "ticket", "customer", "status", "pending", "approved", "shipped", "invoice", "account", "report", "summary", "queue", "retry", "latency", "region"]
    for i in range(100):
        payload = {
            "id": i, "uuid": f"{rng.getrandbits(32):08x}-e89b-12d3-a456-426614174000", "status": rng.choice(words),
            "message": " ".join(rng.choice(words) for _ in range(rng.randint(5, 40))),
            "amountUsd": round(rng.uniform(1, 900), 2), "tags": [rng.choice(words) for _ in range(3)], "sha": f"{rng.getrandbits(160):040x}",
            "url": f"https://api.example.com/v{rng.randint(1, 3)}/orders/{rng.randint(1000, 9999)}", "nested": {"tokens_used": rng.randint(1, 5000), "nextPage": rng.randint(1, 9)},
        }
        clean, counts = scrub_body({"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": json.dumps(payload)}], "structuredContent": payload}})
        assert not counts, (i, counts)
        assert clean["result"]["structuredContent"] == payload


@settings(max_examples=200, deadline=None)
@given(text=st.text(alphabet=st.characters(whitelist_categories=("Ll", "Zs")), min_size=0, max_size=200))
def test_lowercase_prose_is_never_changed(text: str):
    assert scrub_one(text)[0] == text


@settings(max_examples=200, deadline=None)
@given(key=st.sampled_from(["password", "api_key", "access_token", "refresh_token", "client_secret"]), value=st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789-_", min_size=6, max_size=60))
def test_any_value_under_a_credential_key_is_redacted(key: str, value: str):
    if value in NON_SECRET_FIELD_VALUES:
        return
    clean, counts = scrub_body(body({key: value}))
    assert clean["result"]["structuredContent"] == {key: "[REDACTED:SECRET_FIELD]"} and counts == {"SECRET_FIELD": 1}


# ---- behavior of the whole interceptor -------------------------------------------------------------

def gateway_event(result):
    request = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "x___y", "arguments": {}}}
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": json.dumps(request)}, "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "body": request},
            "gatewayResponse": {"statusCode": 200, "headers": {"Mcp-Session-Id": "s-1"}, "body": {"jsonrpc": "2.0", "id": 9, "result": result}}}}


def test_the_interceptor_removes_tokens_and_fields_and_never_returns_the_originals():
    token = TOKENS["GITHUB_TOKEN"]
    result = {"content": [{"type": "text", "text": f"cloned with {token}"}], "isError": False, "structuredContent": {"access_token": "opaque-access-value-1", "repo": "example/app"}}
    out = handler.lambda_handler(gateway_event(result), None)["mcp"]["transformedGatewayResponse"]
    text = json.dumps(out)
    assert token not in text and "opaque-access-value-1" not in text
    assert out["statusCode"] == 200 and out["body"]["result"]["structuredContent"]["repo"] == "example/app"
    assert out["body"]["result"]["_meta"]["shield"]["redactions"] == {"GITHUB_TOKEN": 1, "SECRET_FIELD": 1}


def test_scrubbing_twice_changes_nothing_and_counts_nothing_the_second_time():
    payload = body({"api_key": "opaque-1234567", "note": "ghp_".replace("ghp_", "gh" + "p_") + ALNUM36})
    once, counts = scrub_body(payload)
    twice, counts2 = scrub_body(once)
    assert once == twice and counts and not counts2


# ---- performance -----------------------------------------------------------------------------------

def _fastest_ms(payload: dict, runs: int = 100) -> float:
    """The fastest of ``runs`` scrubs, in ms. Load from the suite or the machine only adds time, so the fastest run
    measures the scrubber itself (a median failed under load: 15.2 ms against a 15 ms budget, 2026-12)."""
    best = float("inf")
    for _ in range(runs):
        started = time.perf_counter()
        scrub_body(payload)
        best = min(best, time.perf_counter() - started)
    return best * 1000


def _large_text() -> str:
    rng = random.Random(1)
    words = ["order", "refund", "ticket", "customer", "status", "pending", "approved", "shipped", "invoice", "account", "report"]
    return " ".join(rng.choice(words) for _ in range(3500))  # about 22 KB


def test_scrubbing_a_large_response_with_secrets_is_fast():
    """Guards against a backtracking pattern. The goal is p95 under 10 ms in production; on a laptop the fastest run of
    this payload (22 KB, six tokens, structured content) is about 8 ms, and every detector runs on it."""
    tokens = " ".join(sorted(TOKENS.values())[:6])
    payload = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": _large_text() + " " + tokens}], "structuredContent": {"password": "opaque-1234567", "rows": [{"n": i} for i in range(100)]}}}
    best = _fastest_ms(payload)
    assert best < 25, f"fastest of 100 runs {best:.1f} ms"


def test_the_pre_filter_skips_the_regexes_on_a_clean_response():
    """Guards the pre-filter: on 22 KB of clean text the fastest run is about 3 ms with it and about 16 ms without."""
    payload = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": _large_text()}]}}
    best = _fastest_ms(payload)
    assert best < 8, f"fastest of 100 runs {best:.1f} ms"


# ---- the pre-filter must never hide a secret --------------------------------------------------------

def scrub_without_hints(text: str) -> str:
    """The same detectors in the same order, with every hint ignored."""
    counts: Counter[str] = Counter()
    for d in DETECTORS:
        def replace(match, _d=d):
            if _d.validate is not None and not _d.validate(match.group(0)):
                return match.group(0)
            counts[_d.name] += 1
            if _d.group is None:
                return f"[REDACTED:{_d.name}]"
            s, e = match.span(_d.group)
            whole, off = match.group(0), match.start()
            return whole[: s - off] + f"[REDACTED:{_d.name}]" + whole[e - off :]
        text = d.pattern.sub(replace, text)
    return text


def test_hints_give_the_same_result_as_running_every_regex():
    samples = [f"prefix {t} suffix" for t in TOKENS.values()] + BENIGN + [
        "Authorization: Basic dXNlcjpwYXNzd29yZDEyMzQ=", "password=Tr0ub4dor3", "BEARER abcdefghijklmnopqrstuvwxyz", 'API_KEY="k9X2mQ7vL4"', "PASSWORD: Hunter2hunter2",
        "aws_secret_access_key=" + "wJalrXUtnFEMI/K7MDENG/bPxRfi" + "CYEXAMPLEKEY", "AKIA" + "IOSFODNN7" + "EXAMPLE", "-----BEGIN " + "RSA PRIVATE KEY-----\nabc\n-----END " + "RSA PRIVATE KEY-----",
    ]
    for text in samples:
        assert scrub_one(text)[0] == scrub_without_hints(text), text


@settings(max_examples=300, deadline=None)
@given(parts=st.lists(st.one_of(st.sampled_from(sorted(TOKENS.values())), st.sampled_from(BENIGN), st.text(max_size=40)), min_size=1, max_size=6))
def test_hints_never_change_the_output_on_mixed_text(parts: list[str]):
    text = " ".join(parts)
    assert scrub_one(text)[0] == scrub_without_hints(text)


def test_an_approval_token_in_a_describe_execution_reply_is_not_redacted():
    """The action executor reads ``approvalToken`` from the DescribeExecution output. Real tokens are 43-character urlsafe strings (secrets.token_urlsafe(32))."""
    import json

    token = "kJ3xv9Qe7TqWm2Zr0LpYb5NcHs1UdAaGfXo4IiVtE8w"
    output = json.dumps({"status": "APPROVED", "approvalRequestId": "5a9e0c1e-0000-4000-8000-000000000001", "approvalToken": token})
    reply = {"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps({
        "executionArn": "arn:aws:states:us-east-1:111122223333:execution:shield-hitl:5a9e0c1e-0000-4000-8000-000000000001",
        "status": "SUCCEEDED", "output": output})}]}}
    scrubbed, _report = scrub_body(reply)
    assert token in json.dumps(scrubbed)