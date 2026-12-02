"""Where the guard gets the current definition of a tool.

``GatewayTargetSchemaSource`` reads the live Gateway target through the control-plane API
(``ListGatewayTargets`` and ``GetGatewayTarget``). Lambda targets with an inline tool schema
are fingerprinted per tool. Connector targets (for example Step Functions) have no tool
schema in their configuration, so the whole connector configuration is fingerprinted.
Anything else (S3 schema, OpenAPI, Smithy, MCP server) is refused, which blocks the call.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from strands_agentcore_shield.errors import ShieldError

from .fingerprints import connector_fingerprint, tool_fingerprint

SEPARATOR = "___"


class SchemaSourceError(ShieldError):
    """Raised when the current definition cannot be determined. The caller must block."""


@dataclass(frozen=True)
class Fingerprint:
    """What the pin is compared with. ``kind`` is ``tool`` (per tool) or ``target`` (whole connector)."""

    kind: Literal["tool", "target"]
    key: str
    sha256: str


class SchemaSource(Protocol):
    """Gives the current fingerprint of a Gateway-qualified tool name."""

    def fingerprint(self, qualified_name: str) -> Fingerprint:
        """Return the fingerprint or raise ``SchemaSourceError``."""
        ...


def split_name(qualified_name: str) -> tuple[str, str]:
    """Split ``<target>___<tool>``. Raises ``SchemaSourceError`` if the name has no separator."""
    target, sep, tool = qualified_name.partition(SEPARATOR)
    if not sep or not target or not tool:
        raise SchemaSourceError("tool name is not <target>___<tool>")
    return target, tool


class LocalSchemaSource:
    """Reads ``<dir>/<target>.json`` files (arrays of tool definitions). For tests and the pin CLI."""

    def __init__(self, directory: Path) -> None:
        """Create the source for ``directory``."""
        self._dir = directory

    def fingerprint(self, qualified_name: str) -> Fingerprint:
        """Fingerprint the tool defined in the local file."""
        target, tool = split_name(qualified_name)
        path = self._dir / f"{target}.json"
        if not path.is_file():
            raise SchemaSourceError("unknown target")
        for definition in json.loads(path.read_text(encoding="utf-8")):
            if definition.get("name") == tool:
                return Fingerprint("tool", qualified_name, tool_fingerprint(definition))
        raise SchemaSourceError("unknown tool")


class GatewayTargetSchemaSource:
    """Reads live definitions from a Gateway, with a short cache.

    A change made to a target is seen after at most ``ttl_seconds``. That is the window in
    which a rug pull can go unnoticed, so keep the TTL short.
    """

    def __init__(self, control_client: Any, gateway_id: str, ttl_seconds: float = 30.0, clock: Callable[[], float] = time.monotonic) -> None:
        """Create the source. ``control_client`` is a boto3 ``bedrock-agentcore-control`` client."""
        self._client, self._gateway, self._ttl, self._clock = control_client, gateway_id, ttl_seconds, clock
        self._ids: dict[str, str] = {}
        self._ids_expire = 0.0
        self._targets: dict[str, tuple[float, dict[str, Any]]] = {}

    def _target_id(self, name: str) -> str:
        now = self._clock()
        if now >= self._ids_expire or name not in self._ids:
            ids: dict[str, str] = {}
            token: str | None = None
            while True:
                page = self._client.list_gateway_targets(gatewayIdentifier=self._gateway, **({"nextToken": token} if token else {}))
                ids.update({t["name"]: t["targetId"] for t in page.get("items", [])})
                token = page.get("nextToken")
                if not token:
                    break
            self._ids, self._ids_expire = ids, now + self._ttl
        if name not in self._ids:
            raise SchemaSourceError("unknown target")
        return self._ids[name]

    def _mcp_config(self, name: str) -> dict[str, Any]:
        now = self._clock()
        cached = self._targets.get(name)
        if cached and now < cached[0]:
            return cached[1]
        response = self._client.get_gateway_target(gatewayIdentifier=self._gateway, targetId=self._target_id(name))
        mcp = (response.get("targetConfiguration") or {}).get("mcp")
        if not isinstance(mcp, dict):
            raise SchemaSourceError("target has no MCP configuration")
        self._targets[name] = (now + self._ttl, mcp)
        return mcp

    def fingerprint(self, qualified_name: str) -> Fingerprint:
        """Fingerprint the live definition. Raises ``SchemaSourceError`` for unsupported targets."""
        target, tool = split_name(qualified_name)
        mcp = self._mcp_config(target)
        lam = mcp.get("lambda")
        if isinstance(lam, dict):
            inline = (lam.get("toolSchema") or {}).get("inlinePayload")
            if not isinstance(inline, list):
                raise SchemaSourceError("lambda target has no inline tool schema")
            for definition in inline:
                if definition.get("name") == tool:
                    return Fingerprint("tool", qualified_name, tool_fingerprint(definition))
            raise SchemaSourceError("tool is not defined by the target")
        connector = mcp.get("connector")
        if isinstance(connector, dict):
            return Fingerprint("target", target, connector_fingerprint(connector))
        raise SchemaSourceError("target type is not supported by the pin guard")
