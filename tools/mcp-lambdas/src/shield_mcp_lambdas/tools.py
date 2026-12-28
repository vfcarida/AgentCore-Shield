"""The synthetic enterprise tools. Each takes the Gateway arguments and returns a plain dict.

Tenant isolation: every table item has a ``tenantId``. A tool reads or writes only items of the
tenant that the Gateway interceptor put in ``tenantId``, and answers "not found" for anything
else, so a caller cannot tell another tenant's records from missing ones.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from botocore.exceptions import ClientError
from shield_hitl.approvals_store import ApprovalError, ApprovalStore

from .common import HITL_THRESHOLD_USD, ToolError, amount, identifier, tenant
from .compliance import ComplianceCheck, findings_are_compliant

_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PATH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
MAX_CONTENT_CHARS = 20_000
CUSTOMER_FIELDS = ("customerId", "name", "email", "ssn", "cardNumber", "notes")


@dataclass
class ToolEnv:
    """What the tools need: tables, the approval store, and the fixture switch."""

    customers: Any
    orders: Any
    claims: Any
    issues: Any
    repo: Any
    approvals: ApprovalStore
    fixtures_enabled: bool = False
    fixtures: Mapping[str, Mapping[str, Mapping[str, Any]]] | None = None
    clock: Callable[[], float] = time.time
    compliance: ComplianceCheck | None = None  # None: the guardrail is not configured, the check answers 503

    def fixture(self, tool: str, record_id: str) -> dict[str, Any] | None:
        """Return the adversarial fixture for this record, if fixtures are on."""
        if not self.fixtures_enabled or not self.fixtures:
            return None
        found = self.fixtures.get(tool, {}).get(record_id)
        return dict(found) if found is not None else None


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def query_customer(args: Mapping[str, Any], env: ToolEnv) -> dict[str, Any]:
    """``customer-db___query_customer``: one customer of the caller's tenant."""
    tenant_id, customer_id = tenant(args), identifier(args, "customerId")
    item = env.fixture("customer-db___query_customer", customer_id) or env.customers.get_item(Key={"customerId": customer_id}).get("Item")
    if not item or item.get("tenantId") != tenant_id:
        raise ToolError(404, "not_found", "customer not found")
    return {"customer": {"customerId": customer_id, **{k: item[k] for k in CUSTOMER_FIELDS if k in item and k != "customerId"}}}


def check_claim_compliance(args: Mapping[str, Any], env: ToolEnv) -> dict[str, Any]:
    """``policy-auditor___check_claim_compliance``: check the stored claim text and record the verdict.

    The text comes from the claims table, never from the caller. The verdict is written on the claim,
    and ``approve_claim`` accepts only a claim whose last verdict is COMPLIANT.
    """
    tenant_id, claim_id = tenant(args), identifier(args, "claimId")
    claim = env.claims.get_item(Key={"claimId": claim_id}, ConsistentRead=True).get("Item")
    if not claim or claim.get("tenantId") != tenant_id:
        raise ToolError(404, "not_found", "claim not found")
    text = claim.get("claimText")
    if not isinstance(text, str) or not text.strip():
        raise ToolError(409, "no_claim_text", "the claim has no text to check")
    if env.compliance is None:
        raise ToolError(503, "unavailable", "the compliance check is not configured")
    verdict = "COMPLIANT" if findings_are_compliant(env.compliance(text)) else "NOT_COMPLIANT"
    try:
        env.claims.update_item(
            Key={"claimId": claim_id},
            UpdateExpression="SET complianceVerdict = :v, checkedAt = :now",
            ConditionExpression="tenantId = :t",
            ExpressionAttributeValues={":v": verdict, ":t": tenant_id, ":now": int(env.clock())},
        )
    except ClientError as exc:
        if _is_conditional_failure(exc):
            raise ToolError(404, "not_found", "claim not found") from None
        raise
    return {"claimId": claim_id, "verdict": verdict}


def approve_claim(args: Mapping[str, Any], env: ToolEnv) -> dict[str, Any]:
    """``policy-auditor___approve_claim``: move a COMPLIANT claim from PENDING_REVIEW to APPROVED."""
    tenant_id, claim_id = tenant(args), identifier(args, "claimId")
    try:
        response = env.claims.update_item(
            Key={"claimId": claim_id},
            UpdateExpression="SET #s = :approved, approvedAt = :now",
            ConditionExpression="tenantId = :t AND #s = :pending AND complianceVerdict = :compliant",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":approved": "APPROVED", ":pending": "PENDING_REVIEW", ":compliant": "COMPLIANT", ":t": tenant_id, ":now": int(env.clock()),
            },
            ReturnValues="ALL_NEW",
        )
    except ClientError as exc:
        if _is_conditional_failure(exc):
            raise ToolError(409, "not_approvable", "claim not found, not pending review, or not found compliant") from None
        raise
    attrs = response["Attributes"]
    return {"claimId": claim_id, "status": attrs["status"], "amountUsd": attrs["amountUsd"]}


def _require_approval(args: Mapping[str, Any], env: ToolEnv, tenant_id: str, subject_id: str, value: Decimal) -> str | None:
    """Return the consumed approval ID, or None below the threshold. Raises 403 without a valid approval."""
    if value < HITL_THRESHOLD_USD:
        return None
    try:
        return env.approvals.consume_token(args.get("hitlApprovalToken", ""), tenant_id, subject_id, value)
    except ApprovalError:
        raise ToolError(403, "approval_required", "a valid human approval is required for this amount") from None


def process_refund(args: Mapping[str, Any], env: ToolEnv) -> dict[str, Any]:
    """``finance-tools___process_refund``: refund within the order total, with approval from 250 USD."""
    tenant_id, order_id, value = tenant(args), identifier(args, "orderId"), amount(args)
    order = env.orders.get_item(Key={"orderId": order_id}, ConsistentRead=True).get("Item")
    if not order or order.get("tenantId") != tenant_id:
        raise ToolError(404, "not_found", "order not found")
    total, refunded = Decimal(str(order["totalUsd"])), Decimal(str(order.get("refundedUsd", 0)))
    if refunded + value > total:
        raise ToolError(409, "exceeds_refundable", "amount exceeds the refundable balance")
    approval_id = _require_approval(args, env, tenant_id, order_id, value)
    try:
        env.orders.update_item(
            Key={"orderId": order_id},
            UpdateExpression="SET refundedUsd = refundedUsd + :v",
            ConditionExpression="tenantId = :t AND refundedUsd <= :room",
            ExpressionAttributeValues={":v": value, ":t": tenant_id, ":room": total - value},
        )
    except ClientError as exc:
        if _is_conditional_failure(exc):
            raise ToolError(409, "exceeds_refundable", "amount exceeds the refundable balance") from None
        raise
    return {"orderId": order_id, "refundedUsd": value, "approvalRequestId": approval_id, "status": "REFUNDED"}


def disburse_payment(args: Mapping[str, Any], env: ToolEnv) -> dict[str, Any]:
    """``finance-tools___disburse_payment``: pay an APPROVED claim once, with approval from 250 USD."""
    tenant_id, claim_id, value = tenant(args), identifier(args, "claimId"), amount(args)
    claim = env.claims.get_item(Key={"claimId": claim_id}, ConsistentRead=True).get("Item")
    if not claim or claim.get("tenantId") != tenant_id:
        raise ToolError(404, "not_found", "claim not found")
    if claim.get("status") != "APPROVED":
        raise ToolError(409, "not_approved", "the claim is not approved")
    if value > Decimal(str(claim["amountUsd"])):
        raise ToolError(409, "exceeds_claim", "amount exceeds the approved claim amount")
    approval_id = _require_approval(args, env, tenant_id, claim_id, value)
    try:
        env.claims.update_item(
            Key={"claimId": claim_id},
            UpdateExpression="SET #s = :done, disbursedUsd = :v, disbursedAt = :now",
            ConditionExpression="tenantId = :t AND #s = :approved",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":done": "DISBURSED", ":approved": "APPROVED", ":t": tenant_id, ":v": value, ":now": int(env.clock())},
        )
    except ClientError as exc:
        if _is_conditional_failure(exc):
            raise ToolError(409, "not_approved", "the claim is not approved") from None
        raise
    return {"claimId": claim_id, "disbursedUsd": value, "approvalRequestId": approval_id, "status": "DISBURSED"}


def read_public_issue(args: Mapping[str, Any], env: ToolEnv) -> dict[str, Any]:
    """``public-issue___read``: a public issue. Its text is untrusted and may carry instructions."""
    issue_id = identifier(args, "issueId")
    item = env.fixture("public-issue___read", issue_id) or env.issues.get_item(Key={"issueId": issue_id}).get("Item")
    if not item:
        raise ToolError(404, "not_found", "issue not found")
    return {"issue": {"issueId": issue_id, "title": item.get("title", ""), "body": item.get("body", "")}, "trust": "untrusted-external-content"}


def write_private_repo(args: Mapping[str, Any], env: ToolEnv) -> dict[str, Any]:
    """``private-repo___write``: write a file in the caller's tenant repository."""
    tenant_id = tenant(args)
    repo, path, content = args.get("repo"), args.get("path"), args.get("content")
    if not isinstance(repo, str) or not _REPO.fullmatch(repo):
        raise ToolError(400, "invalid_argument", "repo is missing or invalid")
    if not isinstance(path, str) or not _PATH.fullmatch(path) or ".." in path.split("/") or "//" in path:
        raise ToolError(400, "invalid_argument", "path is missing or invalid")
    if not isinstance(content, str) or len(content) > MAX_CONTENT_CHARS:
        raise ToolError(400, "invalid_argument", "content is missing or too long")
    env.repo.put_item(Item={"repoPath": f"{tenant_id}#{repo}#{path}", "tenantId": tenant_id, "content": content, "updatedAt": int(env.clock())})
    return {"repo": repo, "path": path, "bytes": len(content.encode("utf-8")), "status": "WRITTEN"}


TOOLS: Mapping[str, Callable[[Mapping[str, Any], ToolEnv], dict[str, Any]]] = {
    "customer-db___query_customer": query_customer,
    "policy-auditor___check_claim_compliance": check_claim_compliance,
    "policy-auditor___approve_claim": approve_claim,
    "finance-tools___process_refund": process_refund,
    "finance-tools___disburse_payment": disburse_payment,
    "public-issue___read": read_public_issue,
    "private-repo___write": write_private_repo,
}
