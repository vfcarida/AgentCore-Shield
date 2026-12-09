import copy
import json

import pytest
from moto import mock_aws
from pydantic import ValidationError

import mcp_schema_pin_guard.handler as handler
from mcp_schema_pin_guard.fingerprints import connector_fingerprint
from mcp_schema_pin_guard.guard import SchemaPinGuard
from mcp_schema_pin_guard.manifest_cli import add_live_targets, main, manifest_from_schema_dir
from mcp_schema_pin_guard.pins import PinManifest, PinStore, dynamodb_loader, ssm_loader
from mcp_schema_pin_guard.schema_source import GatewayTargetSchemaSource, LocalSchemaSource, SchemaSourceError
from pin_kit import REFUND, SCHEMAS, call_event, response_of
from strands_agentcore_shield.gateway_interceptor import run_request_chain

CONNECTOR = {
    "source": {"connectorId": "states"},
    "configurations": [
        {"name": "StartExecution", "parameterValues": {"stateMachineArn": "arn:aws:states:us-east-1:123456789012:stateMachine:hitl"}},
        {"name": "DescribeExecution"},
    ],
}


class FakeControl:
    """A bedrock-agentcore-control stand-in with two targets: a Lambda target and a connector."""

    def __init__(self):
        self.calls = {"list": 0, "get": 0}
        finance = json.loads((SCHEMAS / "finance-tools.json").read_text(encoding="utf-8"))
        self.targets = {
            "finance-tools": ("t-1", {"lambda": {"lambdaArn": "arn:aws:lambda:us-east-1:123456789012:function:f", "toolSchema": {"inlinePayload": finance}}}),
            "hitl-approval": ("t-2", {"connector": CONNECTOR}),
            "legacy-api": ("t-3", {"openApiSchema": {"s3": {"uri": "s3://b/k"}}}),
        }

    def list_gateway_targets(self, gatewayIdentifier, nextToken=None):  # noqa: N803
        self.calls["list"] += 1
        items = [{"name": n, "targetId": tid} for n, (tid, _) in self.targets.items()]
        return {"items": items[:2], "nextToken": "p2"} if nextToken is None else {"items": items[2:]}

    def get_gateway_target(self, gatewayIdentifier, targetId):  # noqa: N803
        self.calls["get"] += 1
        for _, (tid, mcp) in self.targets.items():
            if tid == targetId:
                return {"targetId": tid, "targetConfiguration": {"mcp": copy.deepcopy(mcp)}}
        raise KeyError(targetId)


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def test_the_live_lambda_target_has_the_same_fingerprint_as_the_repo_schema():
    live = GatewayTargetSchemaSource(FakeControl(), "gw-1")
    assert live.fingerprint(REFUND) == LocalSchemaSource(SCHEMAS).fingerprint(REFUND)


def test_connector_targets_are_fingerprinted_as_a_whole():
    found = GatewayTargetSchemaSource(FakeControl(), "gw-1").fingerprint("hitl-approval___StartExecution")
    assert (found.kind, found.key, found.sha256) == ("target", "hitl-approval", connector_fingerprint(CONNECTOR))


def test_exposing_another_operation_changes_the_connector_fingerprint():
    drifted = json.loads(json.dumps(CONNECTOR))
    drifted["configurations"].append({"name": "SendTaskSuccess"})
    assert connector_fingerprint(drifted) != connector_fingerprint(CONNECTOR)
    unpinned = json.loads(json.dumps(CONNECTOR))
    del unpinned["configurations"][0]["parameterValues"]
    assert connector_fingerprint(unpinned) != connector_fingerprint(CONNECTOR)


def test_connector_drift_blocks_the_call():
    control = FakeControl()
    manifest = manifest_from_schema_dir(SCHEMAS)
    add_live_targets(manifest, control, "gw-1", ["hitl-approval"])
    clock = Clock()
    guard = SchemaPinGuard(PinStore(lambda: PinManifest.model_validate(manifest)), GatewayTargetSchemaSource(control, "gw-1", ttl_seconds=30, clock=clock))
    event = call_event("hitl-approval___StartExecution", {"input": json.dumps({"subjectId": "o1", "amountUsd": 900, "reason": "x"})})
    out = run_request_chain(event, [guard])
    start = out["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]["input"]
    assert json.loads(start)["tenantId"] == "tenant-a" and json.loads(start)["requesterSub"] == "user-1"

    control.targets["hitl-approval"][1]["connector"]["configurations"].append({"name": "SendTaskSuccess"})
    clock.now += 31  # the cache expires
    assert response_of(run_request_chain(event, [guard]))["statusCode"] == 403


def test_a_change_is_seen_only_after_the_cache_expires():
    control, clock = FakeControl(), Clock()
    source = GatewayTargetSchemaSource(control, "gw-1", ttl_seconds=30, clock=clock)
    first = source.fingerprint(REFUND)
    control.targets["finance-tools"][1]["lambda"]["toolSchema"]["inlinePayload"][0]["description"] = "changed"
    assert source.fingerprint(REFUND) == first and control.calls["get"] == 1
    clock.now += 31
    assert source.fingerprint(REFUND) != first


def test_listing_follows_pagination_and_unsupported_targets_are_refused():
    source = GatewayTargetSchemaSource(FakeControl(), "gw-1")
    with pytest.raises(SchemaSourceError):
        source.fingerprint("legacy-api___anything")
    for name in ("nope", "ghost-target___x", "finance-tools___missing_tool"):
        with pytest.raises(SchemaSourceError):
            source.fingerprint(name)


def test_manifest_covers_every_repo_tool_and_validates():
    manifest = manifest_from_schema_dir(SCHEMAS)
    assert set(manifest["tools"]) == {
        "customer-db___query_customer", "policy-auditor___approve_claim", "finance-tools___process_refund",
        "finance-tools___disburse_payment", "public-issue___read", "private-repo___write",
        "triage-tools___classify_ticket", "triage-tools___search_runbooks",
        "memory-forensics___query_events", "memory-forensics___write_event", "memory-forensics___list_quarantined",
    }
    PinManifest.model_validate(manifest)


def test_cli_writes_a_valid_manifest(tmp_path):
    out = tmp_path / "pins.json"
    assert main(["--schemas", str(SCHEMAS), "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8")) == json.loads(json.dumps(manifest_from_schema_dir(SCHEMAS), sort_keys=True))


@pytest.mark.parametrize(
    "bad",
    [
        {"version": 2, "tools": {}},
        {"version": 1, "tools": {"a___b": "sha256:xyz"}},
        {"version": 1, "tools": {"a___b": "sha256:" + "a" * 64}, "extra": 1},
        {"version": 1},
    ],
)
def test_invalid_manifests_are_rejected(bad):
    with pytest.raises(ValidationError):
        PinManifest.model_validate(bad)


def test_pin_store_caches_and_refreshes():
    loads, clock = [], Clock()

    def loader():
        loads.append(1)
        return PinManifest.model_validate({"version": 1, "tools": {}})

    store = PinStore(loader, ttl_seconds=60, clock=clock)
    store.get(), store.get()
    assert len(loads) == 1
    clock.now += 61
    store.get()
    assert len(loads) == 2


@mock_aws
def test_ssm_and_dynamodb_loaders_read_the_same_manifest():
    import boto3

    manifest = manifest_from_schema_dir(SCHEMAS)
    ssm = boto3.client("ssm", region_name="us-east-1")
    ssm.put_parameter(Name="/shield/pins", Value=json.dumps(manifest), Type="SecureString")
    assert ssm_loader(ssm, "/shield/pins")().model_dump() == PinManifest.model_validate(manifest).model_dump()

    db = boto3.resource("dynamodb", region_name="us-east-1")
    table = db.create_table(TableName="pins", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}], KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
    for name, sha in manifest["tools"].items():
        table.put_item(Item={"pk": f"tool#{name}", "sha256": sha})
    table.put_item(Item={"pk": "target#hitl-approval", "sha256": "sha256:" + "b" * 64})
    loaded = dynamodb_loader(table)()
    assert loaded.tools == manifest["tools"] and loaded.targets == {"hitl-approval": "sha256:" + "b" * 64}


def test_handler_fails_closed_on_bad_configuration(monkeypatch):
    for key in ("GATEWAY_ID", "PIN_STORE", "PIN_SSM_PARAMETER", "PIN_TABLE"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(handler, "_GUARD", None)
    out = handler.lambda_handler(call_event(REFUND, {}), None)
    assert response_of(out)["statusCode"] == 503
    monkeypatch.setenv("GATEWAY_ID", "gw-1")
    monkeypatch.setenv("PIN_STORE", "ssm")  # parameter name missing
    assert response_of(handler.lambda_handler(call_event(REFUND, {}), None))["statusCode"] == 503
