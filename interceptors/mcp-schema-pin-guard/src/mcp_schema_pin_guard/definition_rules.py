"""Rules a tool definition must meet before it is pinned or called (MCP revision 2026-07-28).

``x-mcp-header`` lets a tool mirror a parameter into an ``Mcp-Param-<name>`` HTTP header, where load
balancers, proxies and logs can read it. The specification says clients must reject a definition whose
``x-mcp-header`` values break its constraints, and that servers should not mark sensitive parameters.
This guard rejects both, because a header is outside the scrubbed response body and outside the
interceptor's view of the arguments.

The rules checked here:

* ``x-mcp-header`` appears only on a direct property of ``inputSchema`` (statically reachable from the root);
* its value is a non-empty HTTP token (RFC 9110 ``tchar``), unique without regard to case;
* the property is a string, integer or boolean (``number`` is not allowed);
* neither the property name nor the header name looks like a credential, personal data or the tenant.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import Any

HEADER_KEY = "x-mcp-header"
_TCHAR = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_PRIMITIVE = frozenset({"string", "integer", "boolean"})
# Parameter or header names that must never travel as a header. Matched without regard to case.
_SENSITIVE = re.compile(
    r"token|password|passwd|secret|api[_-]?key|authorization|auth|credential|cookie|session|private[_-]?key"
    r"|ssn|social|card|cvv|iban|account[_-]?number|email|phone|address|birth|tenant|approval",
    re.IGNORECASE,
)


class DefinitionRejected(ValueError):
    """The tool definition breaks a rule. ``reason`` is a stable code safe to log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _nested_headers(node: Any, depth: int = 0) -> Iterator[None]:
    """Yield once for every ``x-mcp-header`` found anywhere in ``node``."""
    if depth > 64:
        raise DefinitionRejected("schema_too_deep")
    if isinstance(node, Mapping):
        for key, value in node.items():
            if key == HEADER_KEY:
                yield None
            yield from _nested_headers(value, depth + 1)
    elif isinstance(node, list):
        for item in node:
            yield from _nested_headers(item, depth + 1)


def check_tool_definition(definition: Mapping[str, Any]) -> None:
    """Raise ``DefinitionRejected`` if the definition breaks a rule above."""
    schema = definition.get("inputSchema")
    if not isinstance(schema, Mapping):
        raise DefinitionRejected("input_schema_missing")
    properties = schema.get("properties") or {}
    if not isinstance(properties, Mapping):
        raise DefinitionRejected("input_schema_properties_invalid")
    if any(True for _ in _nested_headers({k: v for k, v in schema.items() if k != "properties"})):
        raise DefinitionRejected("header_not_reachable")
    seen: set[str] = set()
    for name, prop in properties.items():
        if not isinstance(prop, Mapping):
            continue
        nested = {k: v for k, v in prop.items() if k != HEADER_KEY}
        if any(True for _ in _nested_headers(nested)):
            raise DefinitionRejected("header_not_reachable")
        if HEADER_KEY not in prop:
            continue
        header = prop[HEADER_KEY]
        if not isinstance(header, str) or not _TCHAR.fullmatch(header):
            raise DefinitionRejected("header_name_invalid")
        if header.lower() in seen:
            raise DefinitionRejected("header_name_duplicate")
        seen.add(header.lower())
        if prop.get("type") not in _PRIMITIVE:
            raise DefinitionRejected("header_type_not_allowed")
        if _SENSITIVE.search(str(name)) or _SENSITIVE.search(header):
            raise DefinitionRejected("header_sensitive_parameter")
