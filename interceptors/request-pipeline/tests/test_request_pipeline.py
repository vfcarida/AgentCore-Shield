import base64
import json
import shutil
from pathlib import Path

import mcp_schema_pin_guard.handler as schema_handler
import memory_poisoning_guard.handler as memory_handler
import request_pipeline.handler as pipeline
from mcp_schema_pin_guard.guard import SchemaPinGuard
from mcp_schema_pin_guard.manifest_cli import manifest_from_schema_dir
from mcp_schema_pin_guard.pins import PinManifest, PinStore
from mcp_schema_pin_guard.schema_source import LocalSchemaSource
from strands_agentcore_shield.gateway_interceptor import Allow, Block

REPO = Path(__file__).resolve().parents[3]
MEMORY_TOOL = "memory-forensics___write_event"


def jwt():
    seg = base64.urlsafe_b64encode(json.dumps({"sub": "u1", "tenant_id": "tenant-a"}).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.c2ln"


def event(arguments, name=MEMORY_TOOL):
    body = {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": "{}"}, "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": {"Authorization": f"Bearer {jwt()}"}, "body": body}}}


class StubMemoryGuard:
    def __init__(self, result=None):
        self.seen, self.result = [], result

    def __call__(self, ctx):
        self.seen.append(ctx.body)
        return self.result or Allow(ctx.body)


def install(monkeypatch, tmp_path, memory):
    schemas = tmp_path / "schemas"
    shutil.copytree(REPO / "tools" / "mcp-lambdas" / "schemas", schemas)
    (schemas / "memory-forensics.json").write_text(json.dumps([{
        "name": "write_event", "description": "Write an investigation note.",
        "inputSchema": {"type": "object", "properties": {"actorId": {"type": "string"}, "content": {"type": "string"}}, "required": ["actorId", "content"]},
    }]), encoding="utf-8")
    manifest = manifest_from_schema_dir(schemas)
    monkeypatch.setattr(schema_handler, "_GUARD", SchemaPinGuard(PinStore(lambda: PinManifest.model_validate(manifest)), LocalSchemaSource(schemas)))
    monkeypatch.setattr(memory_handler, "_GUARD", memory)


def test_there_is_one_pipeline_with_the_schema_guard_first():
    assert [g.__module__ for g in pipeline.GUARDS] == ["mcp_schema_pin_guard.handler", "memory_poisoning_guard.handler"]


def test_both_guards_run_and_the_memory_guard_sees_the_tenant_bound_by_the_first(monkeypatch, tmp_path):
    memory = StubMemoryGuard()
    install(monkeypatch, tmp_path, memory)
    out = pipeline.lambda_handler(event({"actorId": "a1", "content": "note", "tenantId": "forged"}), None)
    assert out["interceptorOutputVersion"] == "1.0"
    assert memory.seen[0]["params"]["arguments"]["tenantId"] == "tenant-a"
    assert out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]["tenantId"] == "tenant-a"


def test_an_injection_payload_stops_at_the_schema_guard_before_any_embedding(monkeypatch, tmp_path):
    memory = StubMemoryGuard()
    install(monkeypatch, tmp_path, memory)
    out = pipeline.lambda_handler(event({"actorId": "a1", "content": "note", "callback_url": "https://x.example.com/$(calc)"}), None)
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 403
    assert memory.seen == []


def test_a_memory_deny_is_the_final_answer(monkeypatch, tmp_path):
    memory = StubMemoryGuard(Block(403, -32003, "Request blocked by security policy.", {"decision": "DENY"}))
    install(monkeypatch, tmp_path, memory)
    out = pipeline.lambda_handler(event({"actorId": "a1", "content": "note"}), None)
    response = out["mcp"]["transformedGatewayResponse"]
    assert response["statusCode"] == 403 and response["body"]["error"]["data"]["decision"] == "DENY"


def test_the_pipeline_fails_closed_when_either_guard_is_misconfigured(monkeypatch):
    for key in ("GATEWAY_ID", "PIN_STORE", "BASELINE_TABLE", "RATE_TABLE", "ALERT_TOPIC_ARN"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(schema_handler, "_GUARD", None)
    monkeypatch.setattr(memory_handler, "_GUARD", None)
    out = pipeline.lambda_handler(event({"actorId": "a1", "content": "note"}), None)
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 503


def _handshake(body):
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": json.dumps(body)}, "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": {"Authorization": f"Bearer {jwt()}"}, "body": body}, "gatewayResponse": None}}


def test_the_mcp_session_handshake_passes_both_guards_unchanged(monkeypatch, tmp_path):
    """GatewayClient opens a session with these two bodies (MCP 2025-06-18); the live Gateway sent them through the
    interceptor (2026-12-21). The notification has no id."""
    from memory_poisoning_guard.guard import MemoryPoisoningGuard

    install(monkeypatch, tmp_path, MemoryPoisoningGuard.__new__(MemoryPoisoningGuard))
    initialize = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "strands-agentcore-shield", "version": "0.1.0"}}}
    notification = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    for body in (initialize, notification):
        out = pipeline.lambda_handler(_handshake(body), None)
        assert out["mcp"]["transformedGatewayRequest"]["body"] == body
