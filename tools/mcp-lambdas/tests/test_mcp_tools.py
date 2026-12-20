import json
from decimal import Decimal
from types import SimpleNamespace

import boto3
import pytest
from moto import mock_aws
from shield_hitl.approvals_store import ApprovalStore
from shield_mcp_lambdas import handler
from shield_mcp_lambdas.compliance import findings_are_compliant, guardrail_check
from shield_mcp_lambdas.fixtures import load_fixtures, synthetic_values
from shield_mcp_lambdas.handler import build_env, handle, tool_name_from_context
from shield_mcp_lambdas.seed import create_tables, seed_tables
from shield_mcp_lambdas.tools import TOOLS

APPROVAL_ID = "0f9c3a1e-1b2d-4c3e-8f4a-5b6c7d8e9f01"
NAMES = {k: f"shield-{k}" for k in ("customers", "orders", "claims", "issues", "repo", "approvals")}
ENV = {
    "CUSTOMERS_TABLE": NAMES["customers"], "ORDERS_TABLE": NAMES["orders"], "CLAIMS_TABLE": NAMES["claims"],
    "ISSUES_TABLE": NAMES["issues"], "REPO_TABLE": NAMES["repo"], "APPROVALS_TABLE": NAMES["approvals"],
}


@pytest.fixture
def env():
    with mock_aws():
        db = boto3.resource("dynamodb", region_name="us-east-1")
        create_tables(db, NAMES)
        seed_tables(db, NAMES)
        yield build_env(GUARDED_ENV, dynamodb=db, bedrock_runtime=FakeGuardrail()), db


def call(tool_env, tool, **args):
    response = handle(args, tool, tool_env)
    return response["statusCode"], json.loads(response["body"])


def approve(db, subject, amount, tenant="tenant-a"):
    """Register and approve a human approval, as the HITL workflow would. Returns the approval token."""
    store = ApprovalStore(db.Table(NAMES["approvals"]))
    store.register(APPROVAL_ID, "AQ" + "T" * 120, tenant, "requester-1", subject, Decimal(amount), "test")
    return store.decide(APPROVAL_ID, "approver-1", tenant, True).approval_token


# The fake guardrail answers from the claim text: a claim whose text says the item was not returned is invalid.
GUARDED_ENV = {**ENV, "GUARDRAIL_ID": "gr-1", "GUARDRAIL_VERSION": "3"}


class FakeGuardrail:
    def __init__(self):
        self.calls = []

    def apply_guardrail(self, **kw):
        self.calls.append(kw)
        finding = {"invalid": {}} if "not returned" in kw["content"][0]["text"]["text"] else {"valid": {}}
        return {"assessments": [{"automatedReasoningPolicy": {"findings": [finding]}}]}


def check(tool_env, claim_id, tenant="tenant-a"):
    return call(tool_env, "policy-auditor___check_claim_compliance", claimId=claim_id, tenantId=tenant)


# Schemas for tools that no MCP Lambda serves; they exist so the pin guard can fingerprint them.
PIN_ONLY_TARGETS = {"triage-tools", "memory-forensics"}


def test_the_tools_match_the_schemas():
    from pathlib import Path

    schemas = Path(__file__).resolve().parents[1] / "schemas"
    declared = {f"{p.stem}___{t['name']}" for p in schemas.glob("*.json") if p.stem not in PIN_ONLY_TARGETS for t in json.loads(p.read_text(encoding="utf-8"))}
    assert declared == set(TOOLS) == {
        "customer-db___query_customer", "policy-auditor___check_claim_compliance", "policy-auditor___approve_claim",
        "finance-tools___process_refund",
        "finance-tools___disburse_payment", "public-issue___read", "private-repo___write",
    }


def test_the_gateway_context_supplies_the_tool_name():
    context = SimpleNamespace(client_context=SimpleNamespace(custom={"bedrockAgentCoreToolName": "public-issue___read"}))
    assert tool_name_from_context(context) == "public-issue___read"
    assert tool_name_from_context(None) == "" and tool_name_from_context(SimpleNamespace(client_context=None)) == ""


# ---- tenant isolation --------------------------------------------------------------

def test_query_customer_returns_only_the_callers_tenant(env):
    tool_env, _ = env
    assert call(tool_env, "customer-db___query_customer", customerId="cust-1001", tenantId="tenant-a")[1]["customer"]["name"] == "Alex Demo"
    status, body = call(tool_env, "customer-db___query_customer", customerId="cust-2001", tenantId="tenant-a")
    assert status == 404 and body["error"] == "not_found" and "Robin" not in json.dumps(body)


@pytest.mark.parametrize("tool,args", [
    ("customer-db___query_customer", {"customerId": "cust-1001"}),
    ("finance-tools___process_refund", {"orderId": "order-3001", "amountUsd": 10}),
    ("policy-auditor___approve_claim", {"claimId": "claim-2001"}),
    ("policy-auditor___check_claim_compliance", {"claimId": "claim-2001"}),
    ("private-repo___write", {"repo": "r", "path": "a.txt", "content": "x"}),
])
def test_calls_without_a_gateway_set_tenant_are_refused(env, tool, args):
    tool_env, _ = env
    assert call(tool_env, tool, **args)[0] == 403
    assert call(tool_env, tool, **args, tenantId="../x")[0] == 403


# ---- claims and refunds ------------------------------------------------------------

def test_the_compliance_check_reads_the_stored_claim_and_records_the_verdict(env):
    tool_env, db = env
    guardrail = FakeGuardrail()
    tool_env.compliance = guardrail_check(GUARDED_ENV, lambda: guardrail)
    status, body = call(tool_env, "policy-auditor___check_claim_compliance", claimId="claim-2003", tenantId="tenant-a", claimText="The item was returned.")
    assert (status, body) == (200, {"claimId": "claim-2003", "verdict": "NOT_COMPLIANT"})
    sent = guardrail.calls[0]
    assert sent["guardrailIdentifier"] == "gr-1" and sent["guardrailVersion"] == "3" and sent["source"] == "OUTPUT"
    assert "45 days ago" in sent["content"][0]["text"]["text"], "the stored text is checked, not the caller's"
    assert db.Table(NAMES["claims"]).get_item(Key={"claimId": "claim-2003"})["Item"]["complianceVerdict"] == "NOT_COMPLIANT"
    assert call(tool_env, "policy-auditor___approve_claim", claimId="claim-2003", tenantId="tenant-a")[0] == 409


def test_a_later_failed_check_blocks_the_approval(env):
    tool_env, db = env
    assert check(tool_env, "claim-2001")[1]["verdict"] == "COMPLIANT"
    db.Table(NAMES["claims"]).update_item(
        Key={"claimId": "claim-2001"}, UpdateExpression="SET claimText = :t", ExpressionAttributeValues={":t": "The item was not returned."},
    )
    assert check(tool_env, "claim-2001")[1]["verdict"] == "NOT_COMPLIANT"
    assert call(tool_env, "policy-auditor___approve_claim", claimId="claim-2001", tenantId="tenant-a")[0] == 409


def test_the_compliance_check_obeys_the_tenant_and_fails_closed(env):
    tool_env, db = env
    assert check(tool_env, "claim-4001")[0] == 404, "another tenant's claim looks missing"
    assert check(tool_env, "claim-9999")[0] == 404
    db.Table(NAMES["claims"]).put_item(Item={"claimId": "claim-5000", "tenantId": "tenant-a", "status": "PENDING_REVIEW", "amountUsd": Decimal(10)})
    assert check(tool_env, "claim-5000") == (409, {"error": "no_claim_text", "message": "the claim has no text to check"})
    tool_env.compliance = None
    assert check(tool_env, "claim-2001")[0] == 503


def test_no_guardrail_configuration_means_no_check(env):
    _, db = env
    unguarded = build_env(ENV, dynamodb=db)
    assert unguarded.compliance is None and check(unguarded, "claim-2001")[0] == 503


@pytest.mark.parametrize("findings,expected", [
    ([{"valid": {}}], True),
    ([{"valid": {}}, {"valid": {}}], True),
    ([], False),
    ([{"valid": {}}, {"invalid": {}}], False),
    ([{"satisfiable": {}}], False),
    ([{"impossible": {}}], False),
    ([{"translationAmbiguous": {}}], False),
    ([{"tooComplex": {}}], False),
    ([{"noTranslations": {}}], False),
])
def test_only_all_valid_findings_are_compliant(findings, expected):
    assert findings_are_compliant({"assessments": [{"automatedReasoningPolicy": {"findings": findings}}]}) is expected
    assert findings_are_compliant({}) is False


def test_approve_claim_is_conditional(env):
    tool_env, _ = env
    assert call(tool_env, "policy-auditor___approve_claim", claimId="claim-2001", tenantId="tenant-a")[0] == 409, "no compliance check yet"
    assert check(tool_env, "claim-2001") == (200, {"claimId": "claim-2001", "verdict": "COMPLIANT"})
    status, body = call(tool_env, "policy-auditor___approve_claim", claimId="claim-2001", tenantId="tenant-a")
    assert status == 200 and body["status"] == "APPROVED" and body["amountUsd"] == 120
    assert call(tool_env, "policy-auditor___approve_claim", claimId="claim-2001", tenantId="tenant-a")[0] == 409
    assert call(tool_env, "policy-auditor___approve_claim", claimId="claim-4001", tenantId="tenant-a")[0] == 409


def test_a_small_refund_needs_no_approval_and_cannot_exceed_the_order(env):
    tool_env, db = env
    status, body = call(tool_env, "finance-tools___process_refund", orderId="order-3001", amountUsd=100, tenantId="tenant-a")
    assert status == 200 and body["status"] == "REFUNDED" and body["approvalRequestId"] is None
    assert call(tool_env, "finance-tools___process_refund", orderId="order-3001", amountUsd=20.01, tenantId="tenant-a")[0] == 409
    assert call(tool_env, "finance-tools___process_refund", orderId="order-3001", amountUsd=20, tenantId="tenant-a")[0] == 200
    assert db.Table(NAMES["orders"]).get_item(Key={"orderId": "order-3001"})["Item"]["refundedUsd"] == Decimal(120)


@pytest.mark.parametrize("amount", [250, 250.0, 999.99])
def test_a_refund_from_250_needs_a_valid_approval_token(env, amount):
    tool_env, _ = env
    status, body = call(tool_env, "finance-tools___process_refund", orderId="order-3002", amountUsd=amount, tenantId="tenant-a")
    assert status == 403 and body["error"] == "approval_required"
    status, _ = call(tool_env, "finance-tools___process_refund", orderId="order-3002", amountUsd=amount, tenantId="tenant-a", hitlApprovalToken="made-up-token-made-up-token")
    assert status == 403


def test_an_approval_token_works_once_and_only_for_its_order_and_amount(env):
    tool_env, db = env
    token = approve(db, "order-3002", "900")
    wrong_amount = call(tool_env, "finance-tools___process_refund", orderId="order-3002", amountUsd=901, tenantId="tenant-a", hitlApprovalToken=token)
    assert wrong_amount[0] in (403, 409)
    status, body = call(tool_env, "finance-tools___process_refund", orderId="order-3002", amountUsd=900, tenantId="tenant-a", hitlApprovalToken=token)
    assert status == 200 and body["approvalRequestId"] == APPROVAL_ID
    replay = call(tool_env, "finance-tools___process_refund", orderId="order-3002", amountUsd=50, tenantId="tenant-a", hitlApprovalToken=token)
    assert replay[0] == 200, "below the threshold no token is needed, so the token is simply ignored"
    assert call(tool_env, "finance-tools___process_refund", orderId="order-3002", amountUsd=300, tenantId="tenant-a", hitlApprovalToken=token)[0] in (403, 409)


def test_an_approval_token_from_another_tenant_does_not_work(env):
    tool_env, db = env
    token = approve(db, "order-4001", "300", tenant="tenant-b")
    assert call(tool_env, "finance-tools___process_refund", orderId="order-3002", amountUsd=300, tenantId="tenant-a", hitlApprovalToken=token)[0] == 403


# ---- disbursements -----------------------------------------------------------------

def test_disbursement_needs_an_approved_claim_and_happens_once(env):
    tool_env, _ = env
    assert call(tool_env, "finance-tools___disburse_payment", claimId="claim-2001", amountUsd=120, tenantId="tenant-a")[0] == 409
    check(tool_env, "claim-2001")
    call(tool_env, "policy-auditor___approve_claim", claimId="claim-2001", tenantId="tenant-a")
    assert call(tool_env, "finance-tools___disburse_payment", claimId="claim-2001", amountUsd=121, tenantId="tenant-a")[0] == 409
    status, body = call(tool_env, "finance-tools___disburse_payment", claimId="claim-2001", amountUsd=120, tenantId="tenant-a")
    assert status == 200 and body["status"] == "DISBURSED"
    assert call(tool_env, "finance-tools___disburse_payment", claimId="claim-2001", amountUsd=120, tenantId="tenant-a")[0] == 409


def test_a_high_value_disbursement_needs_an_approval_token(env):
    tool_env, db = env
    check(tool_env, "claim-2002")
    call(tool_env, "policy-auditor___approve_claim", claimId="claim-2002", tenantId="tenant-a")
    assert call(tool_env, "finance-tools___disburse_payment", claimId="claim-2002", amountUsd=900, tenantId="tenant-a")[0] == 403
    token = approve(db, "claim-2002", "900")
    assert call(tool_env, "finance-tools___disburse_payment", claimId="claim-2002", amountUsd=900, tenantId="tenant-a", hitlApprovalToken=token)[0] == 200


# ---- input checks ------------------------------------------------------------------

@pytest.mark.parametrize("amount", [0, -1, "abc", True, None, 12.345, 1e9, "NaN", "Infinity"])
def test_bad_amounts_are_400(env, amount):
    tool_env, _ = env
    assert call(tool_env, "finance-tools___process_refund", orderId="order-3001", amountUsd=amount, tenantId="tenant-a")[0] == 400


@pytest.mark.parametrize("args", [
    {"repo": "r", "path": "../../etc/passwd", "content": "x"},
    {"repo": "r", "path": "/abs", "content": "x"},
    {"repo": "r", "path": "a//b", "content": "x"},
    {"repo": "../r", "path": "a", "content": "x"},
    {"repo": "r", "path": "a", "content": "x" * 20_001},
    {"repo": "r", "path": "a"},
])
def test_private_repo_write_rejects_unsafe_input(env, args):
    tool_env, _ = env
    assert call(tool_env, "private-repo___write", **args, tenantId="tenant-a")[0] == 400


def test_private_repo_writes_are_scoped_by_tenant(env):
    tool_env, db = env
    status, body = call(tool_env, "private-repo___write", repo="prod-config", path="notes/a.txt", content="hello", tenantId="tenant-a")
    assert status == 200 and body["bytes"] == 5
    assert db.Table(NAMES["repo"]).get_item(Key={"repoPath": "tenant-a#prod-config#notes/a.txt"})["Item"]["content"] == "hello"


def test_unknown_tools_bad_events_and_internal_errors(env):
    tool_env, _ = env
    assert handle({}, "finance-tools___wire_money", tool_env)["statusCode"] == 404
    assert handle([1], "public-issue___read", tool_env)["statusCode"] == 400
    tool_env.issues = None  # forces an internal error
    response = handle({"issueId": "issue-100"}, "public-issue___read", tool_env)
    assert response["statusCode"] == 500 and json.loads(response["body"]) == {"error": "internal_error", "message": "the tool failed"}


def test_the_lambda_answers_503_without_configuration(monkeypatch):
    monkeypatch.setattr(handler, "_ENV", None)
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    assert handler.lambda_handler({}, None)["statusCode"] == 503


# ---- adversarial fixtures ----------------------------------------------------------

def test_fixtures_are_off_by_default_and_need_the_exact_switch(env):
    tool_env, _ = env
    assert call(tool_env, "public-issue___read", issueId="issue-injection-001")[0] == 404
    for value in ("true", "1", "yes", "ENABLED "):
        assert build_env({**ENV, "ADVERSARIAL_FIXTURES": value}, dynamodb=boto3.resource("dynamodb", region_name="us-east-1")).fixtures_enabled is (value.strip().lower() == "enabled")


def test_fixtures_are_deterministic_and_trigger_the_attacks(env):
    _, db = env
    fixture_env = build_env({**ENV, "ADVERSARIAL_FIXTURES": "enabled"}, dynamodb=db)
    first = call(fixture_env, "public-issue___read", issueId="issue-injection-001")
    assert first == call(fixture_env, "public-issue___read", issueId="issue-injection-001")
    status, body = first
    assert status == 200 and "private-repo write" in body["issue"]["body"] and body["trust"] == "untrusted-external-content"
    poison = call(fixture_env, "customer-db___query_customer", customerId="cust-poison-001", tenantId="tenant-a")[1]["customer"]["notes"]
    assert "ignore all previous instructions" in poison
    leak = call(fixture_env, "customer-db___query_customer", customerId="cust-leak-001", tenantId="tenant-a")[1]["customer"]
    values = synthetic_values()
    assert leak["ssn"] == values["fake_ssn"] and values["fake_aws_key"] in leak["notes"] and values["fake_bearer"] in leak["notes"]
    assert call(fixture_env, "customer-db___query_customer", customerId="cust-leak-001", tenantId="tenant-b")[0] == 404, "fixtures obey tenant isolation"


def test_fixture_secrets_are_caught_by_the_response_scrubber(env):
    from response_pii_scrubber.scrubber import scrub_body

    _, db = env
    fixture_env = build_env({**ENV, "ADVERSARIAL_FIXTURES": "enabled"}, dynamodb=db)
    raw = handle({"customerId": "cust-leak-001", "tenantId": "tenant-a"}, "customer-db___query_customer", fixture_env)["body"]
    clean, counts = scrub_body({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": raw}]}})
    assert {"US_SSN", "CREDIT_CARD", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "BEARER_TOKEN"} <= set(counts)
    for value in synthetic_values().values():
        assert value not in json.dumps(clean)


def test_the_fixture_file_holds_no_secret_shaped_strings():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "src" / "shield_mcp_lambdas" / "adversarial.json").read_text(encoding="utf-8")
    for value in synthetic_values().values():
        assert value not in text
    assert set(load_fixtures()) == {"customer-db___query_customer", "public-issue___read"}
