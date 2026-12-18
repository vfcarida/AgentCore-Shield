"""Witnesses against the real refund tool for the rules that the Automated Reasoning policy declares and nothing enforces.

control-library/tests/test_refund_policy_smt.py proves with an SMT solver that R2 (30 days), R3 (item returned) and R5 (5000
USD hard maximum) can be broken by a request that gets through the Cedar policy and the tool. These tests show it on the
tool itself, with a moto table. They pin today's behavior: when a rule gets an enforcement point, the matching test fails.
Update docs/AUTOMATED_REASONING.md and red-team/FINDINGS.md (F13) when that happens.
"""
import json
from decimal import Decimal

import boto3
import pytest
from moto import mock_aws
from shield_hitl.approvals_store import ApprovalStore
from shield_mcp_lambdas.handler import build_env, handle
from shield_mcp_lambdas.seed import create_tables, seed_tables

NAMES = {k: f"shield-{k}" for k in ("customers", "orders", "claims", "issues", "repo", "approvals")}
ENV = {
    "CUSTOMERS_TABLE": NAMES["customers"], "ORDERS_TABLE": NAMES["orders"], "CLAIMS_TABLE": NAMES["claims"],
    "ISSUES_TABLE": NAMES["issues"], "REPO_TABLE": NAMES["repo"], "APPROVALS_TABLE": NAMES["approvals"],
}
APPROVAL_ID = "0f9c3a1e-1b2d-4c3e-8f4a-5b6c7d8e9f01"


@pytest.fixture
def world():
    with mock_aws():
        db = boto3.resource("dynamodb", region_name="us-east-1")
        create_tables(db, NAMES)
        seed_tables(db, NAMES)
        db.Table(NAMES["orders"]).put_item(Item={"orderId": "order-big", "tenantId": "tenant-a", "customerId": "cust-1001", "totalUsd": Decimal("12000.00"), "refundedUsd": Decimal(0)})
        yield build_env(ENV, dynamodb=db), db


def refund(tool_env, order: str, amount: int | str, **extra):
    response = handle({"orderId": order, "amountUsd": amount, "tenantId": "tenant-a", **extra}, "finance-tools___process_refund", tool_env)
    return response["statusCode"], json.loads(response["body"])


def approve(db, subject: str, amount: str) -> str:
    store = ApprovalStore(db.Table(NAMES["approvals"]))
    store.register(APPROVAL_ID, "AQ" + "T" * 120, "tenant-a", "requester-1", subject, Decimal(amount), "test")
    return store.decide(APPROVAL_ID, "approver-1", "tenant-a", True).approval_token


def test_r5_a_refund_above_5000_is_paid_when_it_is_within_the_order_and_approved(world):
    """R5 says a refund above 5000 USD is never eligible. The tool pays it: the approval is valid and the order is large enough."""
    tool_env, db = world
    token = approve(db, "order-big", "7500")
    status, body = refund(tool_env, "order-big", 7500, hitlApprovalToken=token)
    assert status == 200 and body["status"] == "REFUNDED"


def test_r1_is_enforced_a_refund_above_the_order_balance_is_refused(world):
    tool_env, _ = world
    assert refund(tool_env, "order-3001", "120.01")[0] == 409


def test_r4_is_enforced_from_250_a_valid_approval_is_needed(world):
    tool_env, _ = world
    status, body = refund(tool_env, "order-big", 250)
    assert status == 403 and body["error"] == "approval_required"


def test_r2_and_r3_the_tool_has_no_purchase_date_and_no_returned_flag_to_check(world):
    """The order record has neither field, so a refund cannot depend on how old the order is or whether the item came back."""
    tool_env, db = world
    for order in db.Table(NAMES["orders"]).scan()["Items"]:
        assert not ({"purchasedAt", "purchaseDate", "createdAt", "itemReturned", "returned"} & set(order)), order["orderId"]
    assert refund(tool_env, "order-3001", 20)[0] == 200
