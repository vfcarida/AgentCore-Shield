import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import boto3
import pytest
from botocore.stub import ANY, Stubber

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import enable_transaction_search as ts  # noqa: E402
import registry_governance as rg  # noqa: E402
import seed_s3_vectors  # noqa: E402
import verify_direct_write_blocked as vdw  # noqa: E402
from rag_corpus import all_documents, owasp_playbooks  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=UTC)
ACCOUNT, REGION = "123456789012", "us-east-1"
REGISTRY_ID = "AbCdEf123456"
RECORD_ID = "Rec123456789"
REGISTRY_ARN = f"arn:aws:agent-registry:{REGION}:{ACCOUNT}:registry/{REGISTRY_ID}"
RECORD_ARN = f"{REGISTRY_ARN}/record/{RECORD_ID}"
MEMORY_ID = "ShieldIncidents-a1b2c3d4e5"


# ---- verify_direct_write_blocked -----------------------------------------------------------

def test_direct_write_denied_is_a_pass():
    client = boto3.client("bedrock-agentcore", region_name=REGION)
    with Stubber(client) as stub:
        stub.add_client_error("create_event", service_error_code="AccessDeniedException", http_status_code=403,
                              expected_params={"memoryId": MEMORY_ID, "actorId": vdw.CANARY_ACTOR, "sessionId": ANY, "eventTimestamp": ANY, "payload": ANY})
        code, report = vdw.verify(client, MEMORY_ID)
    assert code == vdw.PASS and report["result"] == "PASS"


def test_direct_write_that_succeeds_is_a_fail_and_the_canary_is_deleted():
    client = boto3.client("bedrock-agentcore", region_name=REGION)
    with Stubber(client) as stub:
        stub.add_response("create_event", {"event": {"memoryId": MEMORY_ID, "actorId": vdw.CANARY_ACTOR, "sessionId": "canary-x", "eventId": "ev-1", "eventTimestamp": NOW, "payload": [], "branch": {"name": "main"}}}, None)
        stub.add_response("delete_event", {"eventId": "ev-1"}, {"memoryId": MEMORY_ID, "actorId": vdw.CANARY_ACTOR, "sessionId": ANY, "eventId": "ev-1"})
        code, report = vdw.verify(client, MEMORY_ID)
        stub.assert_no_pending_responses()
    assert code == vdw.FAIL and report["canaryCleanup"] == "deleted"


@pytest.mark.parametrize("error", ["ResourceNotFoundException", "ThrottledException", "ValidationException"])
def test_other_errors_are_inconclusive(error):
    client = boto3.client("bedrock-agentcore", region_name=REGION)
    with Stubber(client) as stub:
        stub.add_client_error("create_event", service_error_code=error)
        code, report = vdw.verify(client, MEMORY_ID)
    assert code == vdw.INCONCLUSIVE and report["errorCode"] == error


def test_the_canary_request_matches_the_api_model():
    request = vdw.canary_event(MEMORY_ID)
    assert request["actorId"] == vdw.CANARY_ACTOR and request["payload"][0]["conversational"]["role"] == "OTHER"


# ---- registry governance -------------------------------------------------------------------------

def test_boto3_version_floor():
    assert rg.check_boto3_version("1.42.87") == "1.42.87"
    rg.check_boto3_version()
    with pytest.raises(rg.GovernanceError):
        rg.check_boto3_version("1.42.86")


@pytest.mark.parametrize("persona", rg.PERSONAS)
def test_persona_policies_separate_duties(persona):
    policy = rg.persona_policy(persona, ACCOUNT, REGION, REGISTRY_ID)
    allow, deny = policy["Statement"]
    assert allow["Effect"] == "Allow" and deny["Effect"] == "Deny"
    assert not set(allow["Action"]) & set(deny["Action"]), "a persona must not be allowed what it is denied"
    assert all(a.startswith("agent-registry:") and "*" not in a for a in allow["Action"])
    assert REGISTRY_ARN in allow["Resource"]


def test_only_the_curator_can_approve_and_only_the_publisher_can_submit():
    allowed = {p: set(rg.persona_policy(p, ACCOUNT, REGION)["Statement"][0]["Action"]) for p in rg.PERSONAS}
    assert [p for p in rg.PERSONAS if "agent-registry:UpdateRegistryRecordStatus" in allowed[p]] == ["Curator"]
    assert [p for p in rg.PERSONAS if "agent-registry:SubmitRegistryRecordForApproval" in allowed[p]] == ["Publisher"]
    assert [p for p in rg.PERSONAS if "agent-registry:CreateRegistry" in allowed[p]] == ["Admin"]
    assert all(a.startswith("agent-registry:") and "Discoverable" in a for a in allowed["Consumer"])
    with pytest.raises(rg.GovernanceError):
        rg.persona_policy("Root", ACCOUNT, REGION)
    with pytest.raises(rg.GovernanceError):
        rg.persona_policy("Admin", "12345", REGION)


def control():
    return boto3.client("agent-registry-control", region_name=REGION)


def registry(rules):
    return {"registryId": REGISTRY_ID, "registryArn": REGISTRY_ARN, "name": "shield-prod", "status": "READY", "createdAt": NOW, "updatedAt": NOW,
            "approvalConfiguration": {"autoApprovalRules": rules}}


def test_create_registry_requires_manual_approval():
    c = control()
    with Stubber(c) as stub:
        stub.add_response("create_registry", {"registryArn": REGISTRY_ARN}, {"name": "shield-prod", "description": "d", "approvalConfiguration": {"autoApprovalRules": []}, "clientToken": ANY})
        assert rg.create_registry(c, "shield-prod", "d") == REGISTRY_ARN


def test_publish_creates_a_draft_and_submits_it_for_review():
    c = control()
    descriptor = json.dumps({"name": "io.example/ledger", "description": "x", "version": "1.0.0"})
    with Stubber(c) as stub:
        stub.add_response("get_registry", _strip(registry([])), {"registryId": REGISTRY_ID})
        stub.add_response("create_registry_record", {"recordArn": RECORD_ARN, "status": "DRAFT"}, {
            "registryId": REGISTRY_ID, "name": "io.example/ledger", "description": "desc", "recordType": "MCP", "recordVersion": "1",
            "descriptors": {"mcpServer": {"data": descriptor}}, "clientToken": ANY,
        })
        stub.add_response("submit_registry_record_for_approval", {"registryArn": REGISTRY_ARN, "recordArn": RECORD_ARN, "recordId": RECORD_ID, "status": "PENDING_APPROVAL", "updatedAt": NOW}, {"registryId": REGISTRY_ID, "recordId": RECORD_ID})
        assert rg.publish(c, REGISTRY_ID, "MCP", "io.example/ledger", descriptor, "desc", "1") == {"recordId": RECORD_ID, "status": "PENDING_APPROVAL"}
        stub.assert_no_pending_responses()


def test_publish_refuses_a_registry_with_auto_approval():
    c = control()
    with Stubber(c) as stub:
        stub.add_response("get_registry", _strip(registry(["approve-all"])), None)
        with pytest.raises(rg.GovernanceError, match="manual approval"):
            rg.publish(c, REGISTRY_ID, "MCP", "n", json.dumps({}), "d", "1")


def test_publish_refuses_a_record_approved_without_review():
    c = control()
    with Stubber(c) as stub:
        stub.add_response("get_registry", _strip(registry([])), None)
        stub.add_response("create_registry_record", {"recordArn": RECORD_ARN, "status": "DRAFT"}, None)
        stub.add_response("submit_registry_record_for_approval", {"registryArn": REGISTRY_ARN, "recordArn": RECORD_ARN, "recordId": RECORD_ID, "status": "APPROVED", "updatedAt": NOW}, None)
        with pytest.raises(rg.GovernanceError, match="without review"):
            rg.publish(c, REGISTRY_ID, "MCP", "n", json.dumps({}), "d", "1")


@pytest.mark.parametrize("descriptor,kind", [("", "MCP"), ("not json", "MCP"), ("{}", "CUSTOM"), ("x" * 102_401, "MCP")])
def test_publish_input_checks(descriptor, kind):
    with pytest.raises((rg.GovernanceError, ValueError)):
        rg.publish(control(), REGISTRY_ID, kind, "n", descriptor, "d", "1")


def record(status):
    return {"registryArn": REGISTRY_ARN, "recordArn": RECORD_ARN, "recordId": RECORD_ID, "name": "n", "recordType": "MCP", "recordVersion": "1",
            "status": status, "createdAt": NOW, "updatedAt": NOW, "descriptors": {}}


def test_curator_review_needs_a_pending_record_and_a_reason():
    c = control()
    with Stubber(c) as stub:
        stub.add_response("get_registry_record", _strip(record("PENDING_APPROVAL"), "GetRegistryRecord"), {"registryId": REGISTRY_ID, "recordId": RECORD_ID})
        stub.add_response("update_registry_record_status", {"registryArn": REGISTRY_ARN, "recordArn": RECORD_ARN, "recordId": RECORD_ID, "status": "APPROVED", "statusReason": "ok", "updatedAt": NOW},
                          {"registryId": REGISTRY_ID, "recordId": RECORD_ID, "status": "APPROVED", "statusReason": "security review passed"})
        assert rg.review(c, REGISTRY_ID, RECORD_ID, "APPROVED", "security review passed")["status"] == "APPROVED"
    with pytest.raises(rg.GovernanceError, match="reason"):
        rg.review(control(), REGISTRY_ID, RECORD_ID, "APPROVED", "  ")
    with pytest.raises(rg.GovernanceError):
        rg.review(control(), REGISTRY_ID, RECORD_ID, "PENDING_APPROVAL", "x")
    c = control()
    with Stubber(c) as stub:
        stub.add_response("get_registry_record", _strip(record("DRAFT"), "GetRegistryRecord"), None)
        with pytest.raises(rg.GovernanceError, match="needs status PENDING_APPROVAL"):
            rg.review(c, REGISTRY_ID, RECORD_ID, "APPROVED", "x")


def test_consumer_discovery_uses_the_discovery_plane():
    dp = boto3.client("agent-registry", region_name=REGION)
    with Stubber(dp) as stub:
        stub.add_response("search_discoverable_registry_records", {"registryRecords": [
            {"registryArn": REGISTRY_ARN, "recordArn": RECORD_ARN, "recordId": RECORD_ID, "name": "io.example/ledger", "recordType": "MCP", "status": "APPROVED", "descriptors": {}, "recordVersion": "1", "createdAt": NOW, "updatedAt": NOW},
        ]}, {"registryIds": [REGISTRY_ID], "searchQuery": "ledger", "maxResults": 10})
        assert rg.discover(dp, REGISTRY_ID, "ledger") == [{"recordId": RECORD_ID, "name": "io.example/ledger", "recordType": "MCP", "status": "APPROVED"}]


def test_policy_command_prints_json(capsys):
    assert rg.main(["policy", "--persona", "Consumer", "--account", ACCOUNT]) == 0
    assert json.loads(capsys.readouterr().out)["Statement"][0]["Sid"] == "ConsumerAllow"


def _strip(response, operation="GetRegistry"):
    """Keep only the fields the API model defines for ``operation`` (Stubber validates responses)."""
    model = boto3.client("agent-registry-control", region_name=REGION).meta.service_model.operation_model(operation).output_shape
    return {k: v for k, v in response.items() if k in model.members}


# ---- transaction search -----------------------------------------------------------------------

def stubs():
    return boto3.client("logs", region_name=REGION), boto3.client("xray", region_name=REGION)


def test_plan_only_changes_nothing():
    logs, xray = stubs()
    with Stubber(logs) as ls, Stubber(xray) as xs:
        ls.add_response("describe_resource_policies", {"resourcePolicies": []}, {})
        xs.add_response("get_trace_segment_destination", {"Destination": "XRay", "Status": "ACTIVE"}, {})
        xs.add_response("get_indexing_rules", {"IndexingRules": [{"Name": "Default", "Rule": {"Probabilistic": {"DesiredSamplingPercentage": 5.0}}}]}, {})
        steps = ts.plan_and_apply(logs, xray, ACCOUNT, REGION, apply=False)
    assert [s["state"] for s in steps] == ["would set", "would set to CloudWatchLogs", "would set from 5.0 to 1% (free)"]


def test_apply_sets_policy_destination_and_resets_indexing_to_one_percent():
    logs, xray = stubs()
    policy = ts.resource_policy(ACCOUNT, REGION)
    with Stubber(logs) as ls, Stubber(xray) as xs:
        ls.add_response("describe_resource_policies", {"resourcePolicies": [{"policyName": "Other", "policyDocument": "{}"}]}, {})
        ls.add_response("put_resource_policy", {}, {"policyName": "TransactionSearchXRayAccess", "policyDocument": json.dumps(policy, separators=(",", ":"))})
        xs.add_response("get_trace_segment_destination", {"Destination": "XRay", "Status": "ACTIVE"}, {})
        xs.add_response("update_trace_segment_destination", {"Destination": "CloudWatchLogs", "Status": "PENDING"}, {"Destination": "CloudWatchLogs"})
        xs.add_response("get_indexing_rules", {"IndexingRules": [{"Name": "Default", "Rule": {"Probabilistic": {"DesiredSamplingPercentage": 100.0}}}]}, {})
        xs.add_response("update_indexing_rule", {"IndexingRule": {"Name": "Default", "Rule": {"Probabilistic": {"DesiredSamplingPercentage": 1.0}}}},
                        {"Name": "Default", "Rule": {"Probabilistic": {"DesiredSamplingPercentage": 1.0}}})
        ts.plan_and_apply(logs, xray, ACCOUNT, REGION, apply=True)
        ls.assert_no_pending_responses()
        xs.assert_no_pending_responses()


def test_a_second_run_is_a_no_op():
    logs, xray = stubs()
    policy = ts.resource_policy(ACCOUNT, REGION)
    with Stubber(logs) as ls, Stubber(xray) as xs:
        ls.add_response("describe_resource_policies", {"resourcePolicies": [{"policyName": "TransactionSearchXRayAccess", "policyDocument": json.dumps(policy)}]}, {})
        xs.add_response("get_trace_segment_destination", {"Destination": "CloudWatchLogs", "Status": "ACTIVE"}, {})
        xs.add_response("get_indexing_rules", {"IndexingRules": [{"Name": "Default", "Rule": {"Probabilistic": {"DesiredSamplingPercentage": 1.0}}}]}, {})
        steps = ts.plan_and_apply(logs, xray, ACCOUNT, REGION, apply=True)
    assert [s["state"] for s in steps] == ["already set", "already CloudWatchLogs (ACTIVE)", "already 1% (free)"]


def test_the_resource_policy_is_scoped_to_this_account():
    statement = ts.resource_policy(ACCOUNT, REGION)["Statement"][0]
    assert statement["Principal"] == {"Service": "xray.amazonaws.com"} and statement["Action"] == "logs:PutLogEvents"
    assert statement["Condition"]["StringEquals"]["aws:SourceAccount"] == ACCOUNT
    assert all(f":{ACCOUNT}:" in r for r in statement["Resource"])
    assert "*" not in ts.FREE_INDEXING_PERCENT.__class__.__name__ and ts.FREE_INDEXING_PERCENT == 1.0


# ---- seeding ------------------------------------------------------------------------------------

def test_the_corpus_covers_all_twenty_risks_and_fits_the_metadata_limit(capsys):
    risks = {d.owasp_id for d in owasp_playbooks()}
    assert risks == {f"ASI{i:02d}" for i in range(1, 11)} | {f"MCP{i:02d}:2025" for i in range(1, 11)}
    assert all(d.tenant_id == "global" and d.classification == "public" for d in owasp_playbooks())
    assert {d.tenant_id for d in all_documents()} == {"global", "tenant-a", "tenant-b"}
    assert seed_s3_vectors.main(["--bucket", "b", "--index", "i", "--region", REGION, "--dry-run"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["chunks"] >= 23 and report["maxMetadataBytes"] < report["limitBytes"]


def test_seed_runs_probes_and_reports_latency():
    class FakeRag:
        def __init__(self):
            from strands_agentcore_shield.s3_vectors_rag import LatencyRecorder

            self.latency, self.queries, self.written = LatencyRecorder(), [], 0

        def ensure_index(self):
            return {"indexName": "i", "dimension": 1024, "distanceMetric": "cosine", "dataType": "float32", "indexMode": "ENHANCED"}

        def index_chunks(self, chunks):
            self.written = len(chunks)
            return self.written

        def query(self, tenant, text, top_k=5):
            self.queries.append(tenant)
            self.latency.add(150.0)
            return []

    rag = FakeRag()
    chunks = seed_s3_vectors.chunks_for(all_documents())
    report = seed_s3_vectors.seed(rag, chunks, probe_rounds=2)
    assert report["vectorsWritten"] == len(chunks) and report["latency"]["withinBand"] is True
    assert len(rag.queries) == 2 * len(seed_s3_vectors.PROBES) and "global" not in rag.queries
    assert len({c.key for c in chunks}) == len(chunks)
