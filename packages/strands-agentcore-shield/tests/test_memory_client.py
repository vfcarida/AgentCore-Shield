import asyncio
import inspect
import json
from datetime import UTC, datetime

import boto3
import httpx
import pytest
from botocore.stub import Stubber

import strands_agentcore_shield.memory_client as memory_client
from strands_agentcore_shield.errors import GatewayError, NamespaceError, SecurityConfigurationError
from strands_agentcore_shield.memory_client import (
    EPISODES_TEMPLATE,
    REFLECTIONS_TEMPLATE,
    EpisodicMemorySpec,
    GatewayMemoryClient,
    MemoryWrite,
    assert_no_legacy_namespaces,
    build_create_memory_request,
    create_memory,
    is_prefix_template,
    resolve,
    validate_custom_key,
    validate_episodic_pair,
    validate_template,
)

GW = "https://gw-mem123.gateway.bedrock-agentcore.us-east-1.amazonaws.com"
MEMORY_ID = "ShieldIncidents-a1b2c3d4e5"
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


# ---- namespaceTemplates syntax -----------------------------------------------------------

def test_the_default_templates_are_valid_and_form_a_prefix_pair():
    validate_episodic_pair(EPISODES_TEMPLATE, REFLECTIONS_TEMPLATE)
    assert EPISODES_TEMPLATE == "/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/"
    assert REFLECTIONS_TEMPLATE == "/tenants/{tenantid}/actors/{actorId}/"


@pytest.mark.parametrize(
    "template,reason",
    [
        ("tenants/{tenantid}/", "start and end"),
        ("/tenants/{tenantid}", "start and end"),
        ("/tenants//x/", "empty"),
        ("/tenants/../x/", "pattern"),
        ("/tenants/x{tenantid}/", "whole path segment"),
        ("/tenants/{tenantId}/", "neither built in"),
        ("/tenants/{orgname}/", "neither built in"),
        ("/tenants/{tenant-id}/", "pattern"),
        ("/tenants/a b/", "pattern"),
        ("/" + "a" * 520 + "/", "length"),
        ("/", "length"),
    ],
)
def test_invalid_templates_are_rejected_with_the_rule(template, reason):
    with pytest.raises(NamespaceError, match=reason):
        validate_template(template)


def test_builtin_variables_keep_their_case():
    validate_template("/strategy/{memoryStrategyId}/actor/{actorId}/session/{sessionId}/")
    with pytest.raises(NamespaceError):
        validate_template("/actor/{actorid}/")  # not the built-in name, and not declared


@pytest.mark.parametrize("key", ["tenantId", "TenantId", "tenant_id", "tenant-id", "1tenant", "actorId", "sessionId", "memoryStrategyId", "a" * 33])
def test_custom_keys_must_be_lowercase_and_not_builtin(key):
    with pytest.raises(NamespaceError):
        validate_custom_key(key)
    assert validate_custom_key("tenantid") == "tenantid"


def test_the_reflections_template_must_be_a_prefix_and_keep_the_tenant():
    with pytest.raises(NamespaceError, match="prefix"):
        validate_episodic_pair(EPISODES_TEMPLATE, "/tenants/{tenantid}/actors/{actorId}/reflections/")
    with pytest.raises(NamespaceError, match="tenant"):
        validate_episodic_pair("/actors/{actorId}/incidents/{sessionId}/", "/actors/{actorId}/", custom_keys=("tenantid",))
    with pytest.raises(NamespaceError, match="tenant"):
        validate_episodic_pair(EPISODES_TEMPLATE, "/tenants/")
    assert is_prefix_template("/a/b/", "/a/b/c/") and not is_prefix_template("/a/bc/", "/a/b/c/")


def test_trailing_slashes_keep_tenants_apart_after_resolution():
    one = resolve(REFLECTIONS_TEMPLATE, {"tenantid": "tenant1", "actorId": "a"})
    ten = resolve(EPISODES_TEMPLATE, {"tenantid": "tenant10", "actorId": "a", "sessionId": "s"})
    assert one == "/tenants/tenant1/actors/a/" and not ten.startswith(one)
    with pytest.raises(NamespaceError):
        resolve(REFLECTIONS_TEMPLATE, {"tenantid": "../x", "actorId": "a"})
    with pytest.raises(NamespaceError):
        resolve(REFLECTIONS_TEMPLATE, {"tenantid": "t"})


# ---- CreateMemory request, validated against the botocore model ------------------------

def test_create_memory_request_uses_namespace_templates_and_passes_the_service_model():
    spec = EpisodicMemorySpec(name="ShieldIncidents", encryption_key_arn="arn:aws:kms:us-east-1:123456789012:key/abc", tags={"project": "shield"})
    request = build_create_memory_request(spec)
    strategy = request["memoryStrategies"][0]["episodicMemoryStrategy"]
    assert strategy["namespaceTemplates"] == [EPISODES_TEMPLATE]
    assert strategy["reflectionConfiguration"] == {"namespaceTemplates": [REFLECTIONS_TEMPLATE]}
    assert request["namespaceKeys"] == [{"key": "tenantid", "validation": {"regexPattern": "^[a-z0-9][a-z0-9-]{0,62}$"}}]
    assert "namespaces" not in json.dumps(request).replace("namespaceTemplates", "").replace("namespaceKeys", "")

    control = boto3.client("bedrock-agentcore-control", region_name="us-east-1")
    with Stubber(control) as stub:  # Stubber validates the parameters against the API model
        stub.add_response("create_memory", {"memory": {
            "arn": "arn:aws:bedrock-agentcore:us-east-1:123456789012:memory/ShieldIncidents-a1b2c3d4e5", "id": MEMORY_ID,
            "name": "ShieldIncidents", "eventExpiryDuration": 30, "status": "CREATING",
            "createdAt": NOW, "updatedAt": NOW,
        }}, request)
        assert create_memory(control, spec)["memory"]["id"] == MEMORY_ID
        stub.assert_no_pending_responses()


def test_legacy_namespaces_field_is_refused_anywhere():
    with pytest.raises(NamespaceError):
        assert_no_legacy_namespaces({"memoryStrategies": [{"episodicMemoryStrategy": {"namespaces": ["/x/"]}}]})
    assert_no_legacy_namespaces({"namespaceTemplates": ["/x/"]})


@pytest.mark.parametrize("over", [{"strategy_name": "bad name"}, {"event_expiry_days": 2}, {"tenant_value_pattern": "x" * 65}, {"reflections_template": "/other/"}])
def test_bad_specs_are_refused(over):
    with pytest.raises((NamespaceError, SecurityConfigurationError)):
        build_create_memory_request(EpisodicMemorySpec(name="m", **over))


# ---- writes through the Gateway ---------------------------------------------------------------

def client_for(handler, token="user-jwt"):
    http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return GatewayMemoryClient(GW, "us-east-1", "shield-memory", MEMORY_ID, lambda: token, http_client=http, clock=lambda: NOW)


def test_create_event_goes_to_the_gateway_connector_with_the_tenant_as_namespace_variable():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"event": {"eventId": "e1"}})

    write = MemoryWrite("tenant-a", "actor-1", "shield-sess-" + "a" * 64, "Refund 900 USD escalated to a human.", metadata={"scenario": "asi02"})
    assert asyncio.run(client_for(handler).create_event(write)) == {"event": {"eventId": "e1"}}
    request = seen[0]
    assert str(request.url) == f"{GW}/shield-memory/memories/{MEMORY_ID}/events"
    assert request.headers["authorization"] == "Bearer user-jwt"
    body = json.loads(request.content)
    assert body["extractionConfig"] == {"namespaceVariables": {"tenantid": "tenant-a"}}
    assert body["actorId"] == "actor-1" and body["payload"][0]["conversational"]["role"] == "ASSISTANT"
    assert body["metadata"] == {"scenario": {"stringValue": "asi02"}}


def test_the_event_body_matches_the_create_event_model():
    body = GatewayMemoryClient.build_event(MemoryWrite("tenant-a", "actor-1", "sess-1", "x"), NOW)
    client = boto3.client("bedrock-agentcore", region_name="us-east-1")
    with Stubber(client) as stub:
        params = {"memoryId": MEMORY_ID, **body, "eventTimestamp": NOW}
        stub.add_response("create_event", {"event": {"memoryId": MEMORY_ID, "actorId": "actor-1", "sessionId": "sess-1", "eventId": "e1", "eventTimestamp": NOW, "payload": [], "branch": {"name": "main"}}}, params)
        client.create_event(**params)


@pytest.mark.parametrize(
    "write",
    [
        MemoryWrite("Tenant-A", "a", "s", "x"),
        MemoryWrite("tenant_a", "a", "s", "x"),
        MemoryWrite("tenant-a", "a/../b", "s", "x"),
        MemoryWrite("tenant-a", "a", "s/x", "x"),
        MemoryWrite("tenant-a", "a", "s" * 101, "x"),
        MemoryWrite("tenant-a", "a", "s", ""),
        MemoryWrite("tenant-a", "a", "s", "x", role="SYSTEM"),
        MemoryWrite("tenant-a", "a", "s", "x", metadata={f"k{i}": "v" for i in range(16)}),
    ],
)
def test_unsafe_writes_are_refused_before_any_request(write):
    with pytest.raises(NamespaceError):
        GatewayMemoryClient.build_event(write, NOW)


def test_retrieve_is_scoped_to_the_callers_actor_prefix():
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"memoryRecordSummaries": []})

    asyncio.run(client_for(handler).retrieve("tenant-a", "actor-1", "refund", top_k=500))
    assert seen[0] == {"namespacePath": "/tenants/tenant-a/actors/actor-1/", "searchCriteria": {"searchQuery": "refund", "topK": 50}}


def test_gateway_errors_and_missing_tokens_fail_closed():
    calls = []
    with pytest.raises(GatewayError):
        asyncio.run(client_for(lambda r: calls.append(r) or httpx.Response(200), token=None).create_event(MemoryWrite("t", "a", "s", "x")))
    assert calls == []
    for response in (httpx.Response(403, json={"error": "denied"}), httpx.Response(200, content=b"not json")):
        with pytest.raises(GatewayError):
            asyncio.run(client_for(lambda r, resp=response: resp).create_event(MemoryWrite("t", "a", "s", "x")))


@pytest.mark.parametrize(
    "url",
    [
        "http://gw-1.gateway.bedrock-agentcore.us-east-1.amazonaws.com",
        "https://bedrock-agentcore.us-east-1.amazonaws.com",  # the Memory data plane itself, not a Gateway
        "https://gw-1.gateway.bedrock-agentcore.eu-west-1.amazonaws.com",
        "https://169.254.169.254",
    ],
)
def test_only_a_gateway_endpoint_of_the_region_is_accepted(url):
    with pytest.raises(SecurityConfigurationError):
        GatewayMemoryClient(url, "us-east-1", "shield-memory", MEMORY_ID, lambda: "t")


def test_the_module_never_creates_a_memory_data_plane_client():
    source = inspect.getsource(memory_client)
    assert "boto3.client(\"bedrock-agentcore\"" not in source and "client('bedrock-agentcore'" not in source
    assert ".create_event(" not in source.replace("async def create_event(", "")
