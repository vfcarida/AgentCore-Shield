"""Stable SHA-256 fingerprints of tool definitions and connector configurations.

Both use RFC 8785 canonical JSON, so key order and whitespace never change a hash.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from typing import Any

from strands_agentcore_shield.jcs import canonicalize

# Every field a client or model may read. MCP 2026-07-28 says annotations are untrusted unless the server is
# trusted, so a change to them (for example readOnlyHint) is a change to the approved definition. ``x-mcp-header``
# lives inside ``inputSchema`` and is covered with it.
_TOOL_KEYS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations", "icons")
_CONNECTOR_KEYS = ("source", "enabled", "configurations")


def _digest(material: Any) -> str:
    return "sha256:" + hashlib.sha256(canonicalize(material)).hexdigest()


def tool_fingerprint(definition: Mapping[str, Any]) -> str:
    """Fingerprint a Gateway tool definition: name, title, description, both schemas, annotations and icons."""
    return _digest({k: definition[k] for k in _TOOL_KEYS if definition.get(k) is not None})


def connector_fingerprint(connector: Mapping[str, Any]) -> str:
    """Fingerprint a connector target configuration: source, enabled operations, and configurations.

    For a Step Functions target this covers the pinned ``stateMachineArn`` and which
    operations are exposed, so a drift such as exposing ``SendTaskSuccess`` changes the hash.
    """
    return _digest({k: connector[k] for k in _CONNECTOR_KEYS if connector.get(k) is not None})
