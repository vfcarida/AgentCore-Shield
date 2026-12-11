"""Strict models for MCP requests and for URL and OAuth fields inside tool arguments.

Mitigates MCP05:2025 and CVE-2025-6514: a server-supplied URL (for example an OAuth
``authorization_endpoint``) that carries shell syntax such as ``$(...)``, backticks, ``;``,
or ``|`` must never reach a client that hands it to a shell or an opener. Any string that
fails a rule is rejected with a short reason code and the value is never echoed.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from strands_agentcore_shield.safe_input import UnsafeInputError, validate_safe_url

MAX_DEPTH = 8
MAX_NODES = 5000
MAX_STRING = 100_000

SafeUrl = Annotated[str, AfterValidator(validate_safe_url)]
SafeToken = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9:._/\-]{1,128}$")]
ToolName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,63}___[A-Za-z0-9_-]{1,64}$")]
MethodName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_/.-]{1,64}$")]

_URL_ADAPTER = TypeAdapter(SafeUrl)
_URL_KEY_NAMES = frozenset({
    "url", "uri", "endpoint", "href", "link", "callback", "webhook", "redirect", "issuer", "resource",
    "resource_metadata", "server_url", "base_url", "jwks_uri",
})
_URL_KEY_SUFFIXES = ("_url", "_uri", "_endpoint", "url", "uri")
_OAUTH_KEYS = frozenset({
    "oauth_metadata", "oauthmetadata", "authorization_server_metadata", "oauth_authorization_server",
    "protected_resource_metadata", "server_metadata",
})
_COMMAND_KEYS = frozenset({"command", "cmd", "exec", "shell", "script", "executable", "argv", "powershell", "bash"})
_URLISH_VALUE = re.compile(
    r"^\s*(https?|ftp|file|javascript|data|vbscript|gopher|ldap|dict|smb|ssh|telnet|jar|blob|chrome|about|ms-[a-z]+):",
    re.IGNORECASE,
)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class ArgumentRejected(ValueError):
    """Raised when tool arguments break a rule. ``code`` is a stable reason without any input value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class JsonRpcRequest(BaseModel):
    """A JSON-RPC 2.0 request as the Gateway receives it."""

    model_config = ConfigDict(extra="forbid", strict=True)

    jsonrpc: Literal["2.0"]
    id: int | str | None = None
    method: MethodName
    params: dict[str, Any] | None = None


class ToolsCallParams(BaseModel):
    """``params`` of a ``tools/call`` request."""

    model_config = ConfigDict(extra="forbid", strict=True, populate_by_name=True)

    name: ToolName
    arguments: dict[str, Any] = Field(default_factory=dict)
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class OAuthMetadata(BaseModel):
    """OAuth authorization-server or protected-resource metadata. Every URL must be safe.

    Unknown fields are kept, but their keys are checked with the same URL rules.
    """

    model_config = ConfigDict(extra="allow", strict=True)

    issuer: SafeUrl | None = None
    authorization_endpoint: SafeUrl | None = None
    token_endpoint: SafeUrl | None = None
    registration_endpoint: SafeUrl | None = None
    jwks_uri: SafeUrl | None = None
    revocation_endpoint: SafeUrl | None = None
    introspection_endpoint: SafeUrl | None = None
    userinfo_endpoint: SafeUrl | None = None
    end_session_endpoint: SafeUrl | None = None
    resource: SafeUrl | None = None
    resource_metadata: SafeUrl | None = None
    scopes_supported: list[SafeToken] | None = None
    response_types_supported: list[SafeToken] | None = None
    grant_types_supported: list[SafeToken] | None = None
    token_endpoint_auth_methods_supported: list[SafeToken] | None = None
    code_challenge_methods_supported: list[Literal["S256", "plain"]] | None = None

    @model_validator(mode="after")
    def _check_extra_fields(self) -> OAuthMetadata:
        for key, value in (self.model_extra or {}).items():
            _check_node(key, value, 1, [0])
        return self


def _is_url_key(key: str) -> bool:
    lowered = key.lower()
    return lowered in _URL_KEY_NAMES or lowered.endswith(_URL_KEY_SUFFIXES)


def _check_url(value: Any) -> None:
    if not isinstance(value, str):
        raise ArgumentRejected("url_not_string")
    try:
        _URL_ADAPTER.validate_python(value)
    except (ValidationError, UnsafeInputError):
        raise ArgumentRejected("unsafe_url") from None


def _check_node(key: str | None, value: Any, depth: int, counter: list[int]) -> None:
    counter[0] += 1
    if depth > MAX_DEPTH:
        raise ArgumentRejected("too_deep")
    if counter[0] > MAX_NODES:
        raise ArgumentRejected("too_large")
    if isinstance(value, dict):
        for child_key, child in value.items():
            if not isinstance(child_key, str):
                raise ArgumentRejected("bad_key")
            lowered = child_key.lower()
            if lowered in _COMMAND_KEYS:
                raise ArgumentRejected("command_field")
            if lowered in _OAUTH_KEYS and isinstance(child, dict):
                try:
                    OAuthMetadata.model_validate(child)
                except (ValidationError, ArgumentRejected):
                    raise ArgumentRejected("unsafe_oauth_metadata") from None
                counter[0] += 1
                continue
            _check_node(child_key, child, depth + 1, counter)
    elif isinstance(value, list):
        for item in value:
            if key is not None and _is_url_key(key) and isinstance(item, str):
                _check_url(item)
                counter[0] += 1
            else:
                _check_node(key, item, depth + 1, counter)
    elif isinstance(value, str):
        if len(value) > MAX_STRING or _CONTROL.search(value):
            raise ArgumentRejected("bad_string")
        if (key is not None and _is_url_key(key) and value) or _URLISH_VALUE.match(value):
            _check_url(value)
    elif key is not None and _is_url_key(key) and value is not None and not isinstance(value, (bool, int, float)):
        raise ArgumentRejected("url_not_string")


def validate_arguments(arguments: dict[str, Any]) -> None:
    """Check tool arguments. Raises ``ArgumentRejected`` with a reason code, never with the value."""
    _check_node(None, arguments, 0, [0])
