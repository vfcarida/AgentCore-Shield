"""Where the guard gets the current definition of a tool.

``GatewayTargetSchemaSource`` reads the live Gateway target through the control-plane API
(``ListGatewayTargets`` and ``GetGatewayTarget``). Lambda targets with an inline tool schema
are fingerprinted per tool, and so are Lambda targets whose tool schema is an S3 object, but only for
a bucket that the caller listed (``allowed_schema_buckets``). Connector targets (for example Step Functions)
have no tool schema in their configuration, so the whole connector configuration is fingerprinted.
Anything else (OpenAPI, Smithy, MCP server, an S3 schema in another bucket) is refused, which blocks the call.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from strands_agentcore_shield.errors import ShieldError

from .definition_rules import DefinitionRejected, check_tool_definition
from .fingerprints import connector_fingerprint, tool_fingerprint

SEPARATOR = "___"
MAX_SCHEMA_BYTES = 1_000_000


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


def checked_fingerprint(definition: dict[str, Any]) -> str:
    """Fingerprint a definition that meets ``definition_rules``. Raises ``SchemaSourceError`` otherwise."""
    try:
        check_tool_definition(definition)
    except DefinitionRejected as exc:
        raise SchemaSourceError(f"tool definition rejected: {exc.reason}") from None
    return tool_fingerprint(definition)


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
                return Fingerprint("tool", qualified_name, checked_fingerprint(definition))
        raise SchemaSourceError("unknown tool")


class GatewayTargetSchemaSource:
    """Reads live definitions from a Gateway, with a short cache.

    A change made to a target is seen after at most ``ttl_seconds``. That is the window in
    which a rug pull can go unnoticed, so keep the TTL short.
    """

    def __init__(
        self,
        control_client: Any,
        gateway_id: str,
        ttl_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        *,
        gateway_name: str | None = None,
        s3_client: Any | None = None,
        allowed_schema_buckets: Collection[str] = (),
    ) -> None:
        """Create the source. ``control_client`` is a boto3 ``bedrock-agentcore-control`` client.

        ``gateway_id`` may be empty when ``gateway_name`` is given. The Gateway cannot name its own interceptor
        Lambda's environment before it exists, so the Lambda looks the Gateway up by name on first use.
        ``s3_client`` and ``allowed_schema_buckets`` enable Lambda targets with an S3 tool schema.
        """
        self._client, self._gateway, self._ttl, self._clock = control_client, gateway_id, ttl_seconds, clock
        self._gateway_name = gateway_name
        self._s3 = s3_client
        self._buckets = frozenset(allowed_schema_buckets)
        self._ids: dict[str, str] = {}
        self._ids_expire = 0.0
        self._targets: dict[str, tuple[float, dict[str, Any]]] = {}
        self._schemas: dict[str, tuple[float, list[Any]]] = {}

    def _gateway_id(self) -> str:
        """The Gateway ID, looked up by name once if it was not given."""
        if self._gateway:
            return self._gateway
        if not self._gateway_name:
            raise SchemaSourceError("no gateway configured")
        token: str | None = None
        while True:
            page = self._client.list_gateways(**({"nextToken": token} if token else {}))
            for item in page.get("items", []):
                if item.get("name") == self._gateway_name:
                    self._gateway = str(item["gatewayId"])
                    return self._gateway
            token = page.get("nextToken")
            if not token:
                raise SchemaSourceError("gateway not found")

    def _s3_definitions(self, uri: str) -> list[Any]:
        """The tool definitions in an S3 schema object, from an allowed bucket only. Fails closed."""
        now = self._clock()
        cached = self._schemas.get(uri)
        if cached and now < cached[0]:
            return cached[1]
        bucket, sep, key = uri.removeprefix("s3://").partition("/")
        if not uri.startswith("s3://") or not sep or not key or bucket not in self._buckets or self._s3 is None:
            raise SchemaSourceError("tool schema bucket is not allowed")
        try:
            body = self._s3.get_object(Bucket=bucket, Key=key)["Body"].read(MAX_SCHEMA_BYTES + 1)
            if len(body) > MAX_SCHEMA_BYTES:
                raise SchemaSourceError("tool schema is too large")
            definitions = json.loads(body)
        except SchemaSourceError:
            raise
        except Exception:  # noqa: BLE001 - any read or parse error means the live definition is unknown
            raise SchemaSourceError("tool schema cannot be read") from None
        if not isinstance(definitions, list):
            raise SchemaSourceError("tool schema is not a list of definitions")
        self._schemas[uri] = (now + self._ttl, definitions)
        return definitions

    def _target_id(self, name: str) -> str:
        now = self._clock()
        if now >= self._ids_expire or name not in self._ids:
            ids: dict[str, str] = {}
            token: str | None = None
            while True:
                page = self._client.list_gateway_targets(gatewayIdentifier=self._gateway_id(), **({"nextToken": token} if token else {}))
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
        response = self._client.get_gateway_target(gatewayIdentifier=self._gateway_id(), targetId=self._target_id(name))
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
            schema = lam.get("toolSchema") or {}
            inline = schema.get("inlinePayload")
            if not isinstance(inline, list):
                uri = (schema.get("s3") or {}).get("uri")
                if not isinstance(uri, str):
                    raise SchemaSourceError("lambda target has no inline or S3 tool schema")
                inline = self._s3_definitions(uri)
            for definition in inline:
                if isinstance(definition, dict) and definition.get("name") == tool:
                    return Fingerprint("tool", qualified_name, checked_fingerprint(definition))
            raise SchemaSourceError("tool is not defined by the target")
        connector = mcp.get("connector")
        if isinstance(connector, dict):
            return Fingerprint("target", target, connector_fingerprint(connector))
        raise SchemaSourceError("target type is not supported by the pin guard")
