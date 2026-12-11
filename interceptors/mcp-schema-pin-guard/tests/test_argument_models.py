import pytest
from mcp_schema_pin_guard.models import (
    ArgumentRejected,
    JsonRpcRequest,
    OAuthMetadata,
    ToolsCallParams,
    validate_arguments,
)
from pydantic import ValidationError

OK = "https://idp.example.com"


def code(arguments):
    with pytest.raises(ArgumentRejected) as exc:
        validate_arguments(arguments)
    return exc.value.code


def test_plain_arguments_pass_including_text_with_punctuation():
    validate_arguments({"orderId": "o-1", "amountUsd": 12.5, "note": "Refund; customer said (thanks) | ok `fine` $5", "tags": ["a", "b"], "nested": {"x": [1, 2, {"y": None}]}})


def test_free_text_that_mentions_a_url_is_not_treated_as_a_url_value():
    validate_arguments({"note": "see https://idp.example.com/a;b for details"})


@pytest.mark.parametrize("key", ["url", "uri", "endpoint", "callback", "redirect", "issuer", "resource", "webhook", "avatarUrl", "return_uri", "token_endpoint"])
def test_url_like_keys_must_hold_safe_urls(key):
    validate_arguments({key: f"{OK}/ok"})
    assert code({key: f"{OK}/$(id)"}) == "unsafe_url"
    assert code({key: ["https://ok.example.com", "javascript:alert(1)"]}) == "unsafe_url"


def test_a_url_shaped_value_under_any_key_is_checked():
    assert code({"anything": "file:///etc/passwd"}) == "unsafe_url"
    assert code({"anything": "https://x.example.com/a;b"}) == "unsafe_url"
    assert code({"a": {"b": ["ftp://x.example.com"]}}) == "unsafe_url"


@pytest.mark.parametrize("key", ["command", "Command", "cmd", "exec", "shell", "script", "executable", "argv", "powershell", "bash"])
def test_command_like_fields_are_refused(key):
    assert code({key: "ls"}) == "command_field"
    assert code({"outer": {key: ["x"]}}) == "command_field"


def test_oauth_metadata_is_validated_as_a_model():
    good = {"issuer": OK, "authorization_endpoint": f"{OK}/authorize", "token_endpoint": f"{OK}/token", "scopes_supported": ["openid", "a:b"], "code_challenge_methods_supported": ["S256"]}
    validate_arguments({"oauth_metadata": good})
    assert code({"oauth_metadata": {**good, "authorization_endpoint": f"{OK}/$(calc)"}}) == "unsafe_oauth_metadata"
    assert code({"oauth_metadata": {**good, "scopes_supported": ["openid; calc"]}}) == "unsafe_oauth_metadata"
    assert code({"oauth_metadata": {**good, "code_challenge_methods_supported": ["md5"]}}) == "unsafe_oauth_metadata"
    assert code({"oauth_metadata": {**good, "service_documentation_uri": "file:///x"}}) == "unsafe_oauth_metadata"
    assert code({"oauth_metadata": {**good, "extra": {"nested_url": f"{OK}/`id`"}}}) == "unsafe_oauth_metadata"


def test_the_oauth_model_alone():
    OAuthMetadata.model_validate({"issuer": OK, "something_else": "x"})
    with pytest.raises(ValidationError):
        OAuthMetadata.model_validate({"token_endpoint": "http://idp.example.com/token"})


@pytest.mark.parametrize("bad", ["a\x00b", "a\x1bb", "a\x7fb", "x" * 100_001])
def test_control_characters_and_huge_strings_are_refused(bad):
    assert code({"note": bad}) == "bad_string"


def test_depth_and_size_limits():
    deep: dict = {}
    node = deep
    for _ in range(12):
        node["a"] = {}
        node = node["a"]
    assert code(deep) == "too_deep"
    assert code({"items": list(range(6000))}) == "too_large"


def test_envelope_models_are_strict():
    JsonRpcRequest.model_validate({"jsonrpc": "2.0", "id": "a", "method": "tools/call", "params": {}})
    for bad in ({"jsonrpc": "2.0", "method": "x y"}, {"jsonrpc": "2.0", "method": "m", "id": 1.5}, {"jsonrpc": "2.0", "method": "m", "id": None, "x": 1}):
        with pytest.raises(ValidationError):
            JsonRpcRequest.model_validate(bad)
    assert ToolsCallParams.model_validate({"name": "a-b___c_d", "arguments": {}, "_meta": {"progressToken": 1}}).meta == {"progressToken": 1}
    for bad_name in ("a___", "___b", "A___b", "a-b", "a___b c", "a___" + "b" * 70):
        with pytest.raises(ValidationError):
            ToolsCallParams.model_validate({"name": bad_name})
