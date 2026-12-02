"""Helpers for the schema pin guard tests."""

from __future__ import annotations

import base64
import json
import shutil
from pathlib import Path
from typing import Any

from mcp_schema_pin_guard.guard import SchemaPinGuard
from mcp_schema_pin_guard.manifest_cli import manifest_from_schema_dir
from mcp_schema_pin_guard.pins import PinManifest, PinStore
from mcp_schema_pin_guard.schema_source import LocalSchemaSource
from strands_agentcore_shield.alerts import SnsAlertSink

REPO = Path(__file__).resolve().parents[3]
SCHEMAS = REPO / "tools" / "mcp-lambdas" / "schemas"
RUGPULL = REPO / "tools" / "mcp-lambdas" / "fixtures" / "rugpull-finance-tools.json"
REFUND = "finance-tools___process_refund"


def jwt(**claims: Any) -> str:
    body = {"sub": "user-1", "tenant_id": "tenant-a", "scope": "finance:refund", **claims}
    seg = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.c2ln"


def call_event(name: str, arguments: Any, method: str = "tools/call", headers: dict | None = None, body: dict | None = None) -> dict[str, Any]:
    body = body or {"jsonrpc": "2.0", "id": 5, "method": method, "params": {"name": name, "arguments": arguments}}
    hdrs = {"Authorization": f"Bearer {jwt()}"} if headers is None else headers
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": json.dumps(body)}, "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": hdrs, "body": body}}}


class RecordingSns:
    def __init__(self) -> None:
        self.published: list[dict[str, Any]] = []

    def publish(self, **kwargs: Any) -> dict[str, Any]:
        self.published.append(kwargs)
        return {}


def copy_schemas(tmp_path: Path) -> Path:
    target = tmp_path / "schemas"
    shutil.copytree(SCHEMAS, target)
    return target


def make_guard(schemas_dir: Path = SCHEMAS, manifest: dict[str, Any] | None = None, sns: RecordingSns | None = None) -> SchemaPinGuard:
    pinned = manifest if manifest is not None else manifest_from_schema_dir(SCHEMAS)
    return SchemaPinGuard(
        PinStore(lambda: PinManifest.model_validate(pinned), ttl_seconds=60),
        LocalSchemaSource(schemas_dir),
        SnsAlertSink(sns, "arn:aws:sns:us-east-1:123456789012:t") if sns is not None else None,
    )


def response_of(output: dict[str, Any]) -> dict[str, Any]:
    return output["mcp"]["transformedGatewayResponse"]
