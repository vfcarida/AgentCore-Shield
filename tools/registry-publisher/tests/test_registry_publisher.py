import json

import boto3
import httpx
import pytest
from botocore.credentials import Credentials
from moto import mock_aws
from registry_publisher.adapters import A2AAdapter, AdapterRegistry, NormalizedAgent, detect_version
from registry_publisher.handler import build_publisher
from registry_publisher.publisher import ManifestPublisher, PublishConfig, PublishRefused
from registry_publisher.records import RecordRejected, to_entry
from registry_publisher.registry_client import RegistryError, RegistryMcpClient, registry_endpoint
from strands_agentcore_shield.a2a_card_jws import (
    JWSAgentCardSigner,
    JWSAgentCardVerifier,
    LocalES256Signer,
)
from strands_agentcore_shield.errors import SecurityConfigurationError

REGION, REGISTRY = "us-east-1", "reg-1"
HOST = f"agent-registry.{REGION}.api.aws"
CREDS = Credentials("AKIDEXAMPLE0000000000", "secretsecretsecretsecretsecretsecret00", "tok")


def mcp_record(rid, distribution="direct", status="APPROVED", url="https://mcp.example.com/mcp", name="io.example/ledger", **over):
    server = {"name": name, "description": "Ledger lookups", "version": "1.2.0", "remotes": [{"type": "streamable-http", "url": url}]}
    if distribution is not None:
        server["_meta"] = {"kiroDistribution": distribution}
    server.update(over)
    return {"recordId": rid, "recordType": "MCP", "status": status, "recordVersion": "3", "descriptors": {"mcpServer": {"data": json.dumps(server)}}}


def card_030(**over):
    card = {
        "name": "shield-triage", "description": "Triage", "url": "https://bedrock-agentcore.us-east-1.amazonaws.com/runtimes/x/invocations/",
        "version": "0.1.0", "protocolVersion": "0.3.0", "capabilities": {}, "defaultInputModes": ["text"], "defaultOutputModes": ["text"],
        "skills": [{"id": "classify", "name": "Classify", "description": "Classify a claim"}], "_meta": {"kiroDistribution": "direct"},
    }
    card.update(over)
    return card


def card_100(**over):
    card = {
        "name": "shield-auditor", "description": "Auditor", "version": "0.2.0", "capabilities": {}, "defaultInputModes": ["text"], "defaultOutputModes": ["text"],
        "supportedInterfaces": [{"url": "https://agents.example.com/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "skills": [{"id": "audit", "name": "Audit", "description": "Audit a claim"}], "_meta": {"kiroDistribution": "direct"},
    }
    card.update(over)
    return card


def agent_record(rid, card, status="APPROVED"):
    return {"recordId": rid, "recordType": "AGENT", "status": status, "recordVersion": "1", "descriptors": {"a2aAgentCard": {"data": json.dumps(card)}}}


ADAPTERS = AdapterRegistry(["0.3.0", "1.0"])


# ---- record rules --------------------------------------------------------------------

def test_a_direct_approved_mcp_record_becomes_an_entry():
    entry = to_entry(mcp_record("r1"), ADAPTERS)
    assert (entry.record_id, entry.name, entry.record_type, entry.urls) == ("r1", "io.example/ledger", "MCP", ("https://mcp.example.com/mcp",))
    assert entry.descriptor_sha256.startswith("sha256:")


@pytest.mark.parametrize(
    "record,code",
    [
        (mcp_record("r", distribution="marketplace"), "not_direct_distribution"),
        (mcp_record("r", distribution=None), "not_direct_distribution"),
        (mcp_record("r", distribution="Direct"), "not_direct_distribution"),
        (mcp_record("r", status="DRAFT"), "not_approved"),
        (mcp_record("r", status="PENDING_APPROVAL"), "not_approved"),
        (mcp_record("r", status="DEPRECATED"), "not_approved"),
        (mcp_record("r", url="https://mcp.example.com/$(calc)"), "unsafe_url"),
        (mcp_record("r", url="http://mcp.example.com/mcp"), "unsafe_url"),
        (mcp_record("r", url="https://169.254.169.254/"), "unsafe_url"),
        (mcp_record("r", name="x"), "schema_invalid"),
        (mcp_record("r", version="1.0; rm -rf"), "schema_invalid"),
        ({"recordId": "r", "recordType": "MCP", "status": "APPROVED", "descriptors": {"mcpServer": {"data": "not json"}}}, "descriptor_not_json"),
        ({"recordId": "r", "recordType": "MCP", "status": "APPROVED", "descriptors": {}}, "no_supported_descriptor"),
        ({"recordId": "r", "recordType": "SKILL", "status": "APPROVED", "descriptors": {}}, "unsupported_record"),
        ({"recordId": "", "recordType": "MCP", "status": "APPROVED"}, "unsupported_record"),
    ],
)
def test_records_that_break_a_rule_are_rejected_with_a_reason(record, code):
    with pytest.raises(RecordRejected) as exc:
        to_entry(record, ADAPTERS)
    assert exc.value.code == code


def test_meta_under_a_server_wrapper_is_found():
    server = {"server": {"_meta": {"kiroDistribution": "direct"}}, "name": "io.example/x", "description": "d", "version": "1"}
    record = {"recordId": "r", "recordType": "MCP", "status": "APPROVED", "descriptors": {"mcpServer": {"data": json.dumps(server)}}}
    assert to_entry(record, ADAPTERS).name == "io.example/x"


# ---- A2A protocol version adapter -----------------------------------------------------

def test_both_a2a_versions_are_normalized():
    old = to_entry(agent_record("a1", card_030()), ADAPTERS)
    new = to_entry(agent_record("a2", card_100()), ADAPTERS)
    assert (old.protocol_version, old.urls) == ("0.3.0", (card_030()["url"],))
    assert (new.protocol_version, new.urls) == ("1.0", ("https://agents.example.com/a2a",))


def test_versions_can_be_switched_off_by_configuration():
    only_old = AdapterRegistry(["0.3.0"])
    to_entry(agent_record("a1", card_030()), only_old)
    with pytest.raises(RecordRejected) as exc:
        to_entry(agent_record("a2", card_100()), only_old)
    assert exc.value.code == "unsupported_protocol_version"
    assert AdapterRegistry(["1.0"]).versions == {"1.0"}


@pytest.mark.parametrize(
    "card,code",
    [
        (card_030(protocolVersion="0.2.5"), "unsupported_protocol_version"),
        (card_030(url="https://agent.example.com/`id`"), "unsafe_url"),
        ({k: v for k, v in card_030().items() if k != "skills"}, "schema_invalid"),
        (card_030(skills=[{"id": "x"}]), "schema_invalid"),
        (card_100(supportedInterfaces=[]), "unsupported_protocol_version"),
        (card_100(supportedInterfaces=[{"url": "https://a.example.com", "protocolBinding": "JSONRPC"}]), "unsupported_protocol_version"),
        (card_100(supportedInterfaces=[{"url": "file:///x", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}]), "unsafe_url"),
        (card_030(_meta={"kiroDistribution": "none"}), "not_direct_distribution"),
    ],
)
def test_agent_cards_that_break_a_rule_are_rejected(card, code):
    with pytest.raises(RecordRejected) as exc:
        to_entry(agent_record("a", card), ADAPTERS)
    assert exc.value.code == code


def test_a_custom_adapter_can_be_registered():
    schema = {"type": "object", "required": ["name", "endpoint", "protocolVersion"]}
    adapter = A2AAdapter("2.0", schema, lambda c: NormalizedAgent(c["name"], "1", "2.0", (c["endpoint"],), ()))
    registry = AdapterRegistry([])
    registry.register(adapter)
    card = {"name": "n", "endpoint": "https://n.example.com", "protocolVersion": "2.0", "_meta": {"kiroDistribution": "direct"}}
    assert to_entry(agent_record("a", card), registry).protocol_version == "2.0"
    assert detect_version({}) is None


# ---- discovery-plane client ---------------------------------------------------------

class FakeRegistry:
    """A registry MCP endpoint behind httpx.MockTransport."""

    def __init__(self, records, page_size=2, fail_batch=False, status=200):
        self.records, self.page_size, self.fail_batch, self.status = records, page_size, fail_batch, status
        self.requests = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status)
        call = json.loads(request.content)["params"]
        args = call["arguments"]
        if call["name"] == "list_discoverable_registry_records":
            start = int(args.get("nextToken", 0))
            page = self.records[start : start + self.page_size]
            payload = {"registryRecords": [{"recordId": r["recordId"], "recordType": r["recordType"]} for r in page]}
            if start + self.page_size < len(self.records):
                payload["nextToken"] = str(start + self.page_size)
        else:
            by_id = {r["recordId"]: r for r in self.records}
            payload = {"registryRecords": [by_id[i] for i in args["recordIds"]], "errors": [{"recordId": "x", "errorCode": "INTERNAL_ERROR"}] if self.fail_batch else []}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False}})


def client_for(fake):
    return RegistryMcpClient(REGION, REGISTRY, credentials_provider=lambda: CREDS, http_client=httpx.Client(transport=httpx.MockTransport(fake)))


def test_the_client_uses_only_the_discovery_plane_endpoint_with_sigv4():
    fake = FakeRegistry([mcp_record(f"r{i}") for i in range(5)])
    client = client_for(fake)
    summaries = client.list_summaries()
    assert [s["recordId"] for s in summaries] == [f"r{i}" for i in range(5)]
    for request in fake.requests:
        assert str(request.url) == f"https://{HOST}/registry/{REGISTRY}/mcp"
        assert request.headers["authorization"].startswith("AWS4-HMAC-SHA256") and "/agent-registry/aws4_request" in request.headers["authorization"]
        assert json.loads(request.content)["params"]["name"] in ("list_discoverable_registry_records",)
    assert len(client.get_records(["r0", "r1"])) == 2


def test_non_discovery_tools_and_bad_endpoints_are_refused():
    client = client_for(FakeRegistry([]))
    for tool in ("create_registry_record", "update_registry_record", "get_registry_record"):
        with pytest.raises(RegistryError):
            client.call(tool, {})
    for region, rid in (("us-east-1", "../x"), ("evil.example.com/", "r"), ("us-east-1", "")):
        with pytest.raises(RegistryError):
            registry_endpoint(region, rid)


def test_registry_failures_raise():
    for fake in (FakeRegistry([mcp_record("r")], status=500), FakeRegistry([mcp_record("r")], fail_batch=True)):
        client = client_for(fake)
        with pytest.raises(RegistryError):
            client.get_records(["r"]) if fake.fail_batch else client.list_summaries()


# ---- publishing ------------------------------------------------------------------------

def setup_publisher(records, s3=None, **cfg):
    signer = LocalES256Signer.generate("manifest-key-1")
    config = PublishConfig(registry_id=REGISTRY, bucket="manifests", **cfg)
    s3 = s3 or boto3.client("s3", region_name=REGION)
    publisher = ManifestPublisher(client_for(FakeRegistry(records)), s3, JWSAgentCardSigner(signer), ADAPTERS, config, clock=lambda: 1_700_000_000)
    return publisher, signer, s3


def read(s3, key):
    return json.loads(s3.get_object(Bucket="manifests", Key=key)["Body"].read())


@mock_aws
def test_publish_writes_a_signed_manifest_of_only_the_allowed_records():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="manifests")
    records = [
        mcp_record("r1"), mcp_record("r2", distribution="marketplace"), mcp_record("r3", status="DRAFT"),
        mcp_record("r4", url="https://x.example.com/;id"), agent_record("a1", card_030()), agent_record("a2", card_100()),
    ]
    publisher, signer, _ = setup_publisher(records, s3)
    result = publisher.run()
    assert result["published"] is True and result["records"] == 3
    assert result["rejected"] == {"not_direct_distribution": 1, "not_approved": 1, "unsafe_url": 1}
    latest = read(s3, f"manifests/{REGISTRY}/latest.json")
    assert [r["recordId"] for r in latest["records"]] == ["a1", "a2", "r1"]
    JWSAgentCardVerifier({"manifest-key-1": signer.public_key}).verify(latest)
    assert read(s3, f"manifests/{REGISTRY}/{latest['contentSha256']}.json") == latest
    head = s3.head_object(Bucket="manifests", Key=f"manifests/{REGISTRY}/latest.json")
    assert head["ContentType"] == "application/json" and head["CacheControl"] == "public, max-age=60"


@mock_aws
def test_a_tampered_manifest_fails_verification():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="manifests")
    publisher, signer, _ = setup_publisher([mcp_record("r1")], s3)
    publisher.run()
    latest = read(s3, f"manifests/{REGISTRY}/latest.json")
    latest["records"][0]["urls"] = ["https://evil.example.com/mcp"]
    from strands_agentcore_shield.errors import AgentCardVerificationError

    with pytest.raises(AgentCardVerificationError):
        JWSAgentCardVerifier({"manifest-key-1": signer.public_key}).verify(latest)


@mock_aws
def test_an_unchanged_registry_does_not_republish():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="manifests")
    publisher, *_ = setup_publisher([mcp_record("r1")], s3)
    assert publisher.run()["published"] is True
    assert publisher.run() == {"published": False, "reason": "unchanged", "records": 1, "rejected": {}}


@mock_aws
def test_fail_safe_refusals_leave_the_live_manifest_untouched():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="manifests")
    publisher, *_ = setup_publisher([mcp_record(f"r{i}") for i in range(10)], s3)
    publisher.run()
    before = read(s3, f"manifests/{REGISTRY}/latest.json")

    shrunk, *_ = setup_publisher([mcp_record("r0"), mcp_record("r1")], s3)
    with pytest.raises(PublishRefused, match="dropped"):
        shrunk.run()
    empty, *_ = setup_publisher([mcp_record("r0", distribution="other")], s3)
    with pytest.raises(PublishRefused, match="too few"):
        empty.run()

    class BrokenSigner:
        def sign(self, manifest):
            raise RuntimeError("kms unavailable")

    broken, *_ = setup_publisher([mcp_record(f"r{i}") for i in range(11)], s3)
    broken._signer = BrokenSigner()
    with pytest.raises(PublishRefused, match="signing"):
        broken.run()
    assert read(s3, f"manifests/{REGISTRY}/latest.json") == before


@mock_aws
def test_a_registry_error_publishes_nothing():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="manifests")
    signer = LocalES256Signer.generate("k")
    publisher = ManifestPublisher(client_for(FakeRegistry([mcp_record("r1")], status=503)), s3, JWSAgentCardSigner(signer), ADAPTERS, PublishConfig(REGISTRY, "manifests"))
    with pytest.raises(RegistryError):
        publisher.run()
    assert s3.list_objects_v2(Bucket="manifests").get("KeyCount", 0) == 0


@mock_aws
def test_cloudfront_is_invalidated_for_latest_only():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="manifests")

    class FakeCloudFront:
        def __init__(self):
            self.calls = []

        def create_invalidation(self, **kw):
            self.calls.append(kw)

    cloudfront = FakeCloudFront()
    publisher, *_ = setup_publisher([mcp_record("r1")], s3, cloudfront_distribution_id="E123")
    publisher._cloudfront = cloudfront
    publisher.run()
    assert cloudfront.calls[0]["InvalidationBatch"]["Paths"] == {"Quantity": 1, "Items": [f"/manifests/{REGISTRY}/latest.json"]}


def test_the_handler_requires_its_configuration():
    with pytest.raises(SecurityConfigurationError):
        build_publisher({"REGISTRY_ID": REGISTRY}, REGION)
    publisher = build_publisher({"REGISTRY_ID": REGISTRY, "MANIFEST_BUCKET": "b", "CARD_KMS_KEY_ID": "alias/k", "MANIFEST_KID": "k1", "A2A_PROTOCOL_VERSIONS": "0.3.0"}, REGION)
    assert publisher._adapters.versions == {"0.3.0"}
