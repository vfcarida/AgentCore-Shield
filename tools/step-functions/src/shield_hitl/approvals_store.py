"""The approvals table: one item per human-approval request.

Secrets in an item, and who may read them:

* ``taskToken`` is the Step Functions callback token. Only this module's ``decide`` and
  ``task_token_for_heartbeat`` return it, and only to the callback Lambda, which uses it for
  ``SendTaskSuccess``, ``SendTaskFailure``, and ``SendTaskHeartbeat``. Public reads, lists,
  and the token index never project it. It never leaves the callback Lambda.
* ``approvalTokenHash`` is the SHA-256 of the approval token. The plaintext token is made
  at decision time, goes into the task output (so the executor can read it from the
  execution output), and is not stored. Finance tools consume it once.

Table: partition key ``approvalRequestId`` (S), TTL attribute ``expiresAt``.
Index ``tenant-status-index``: ``tenantId`` + ``statusCreated``.
Index ``token-hash-index``: ``approvalTokenHash``, projecting only the fields a consumer needs.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from strands_agentcore_shield.errors import ShieldError

PENDING, APPROVED, REJECTED, EXPIRED = "PENDING", "APPROVED", "REJECTED", "EXPIRED"
TENANT_INDEX = "tenant-status-index"
TOKEN_INDEX = "token-hash-index"
PUBLIC_FIELDS = ("approvalRequestId", "subjectId", "amountUsd", "reason", "status", "createdAt", "expiresAt")
TOKEN_INDEX_FIELDS = ["tenantId", "subjectId", "amountUsd", "status", "tokenExpiresAt", "consumedAt"]
DEFAULT_REQUEST_TTL = 3600
DEFAULT_TOKEN_TTL = 900


class ApprovalError(ShieldError):
    """Raised when an approval cannot be used. ``code`` is generic so it gives no oracle to a caller."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def table_definition(table_name: str) -> dict[str, Any]:
    """Return ``CreateTable`` arguments for the approvals table (used by tests and as an IaC reference)."""
    return {
        "TableName": table_name,
        "BillingMode": "PAY_PER_REQUEST",
        "AttributeDefinitions": [
            {"AttributeName": "approvalRequestId", "AttributeType": "S"},
            {"AttributeName": "tenantId", "AttributeType": "S"},
            {"AttributeName": "statusCreated", "AttributeType": "S"},
            {"AttributeName": "approvalTokenHash", "AttributeType": "S"},
        ],
        "KeySchema": [{"AttributeName": "approvalRequestId", "KeyType": "HASH"}],
        "GlobalSecondaryIndexes": [
            {
                "IndexName": TENANT_INDEX,
                "KeySchema": [{"AttributeName": "tenantId", "KeyType": "HASH"}, {"AttributeName": "statusCreated", "KeyType": "RANGE"}],
                "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["approvalRequestId", "subjectId", "amountUsd", "reason", "status", "createdAt", "expiresAt", "requesterSub"]},
            },
            {
                "IndexName": TOKEN_INDEX,
                "KeySchema": [{"AttributeName": "approvalTokenHash", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "INCLUDE", "NonKeyAttributes": ["approvalRequestId", *TOKEN_INDEX_FIELDS]},
            },
        ],
    }


def hash_token(token: str) -> str:
    """Return the SHA-256 hex digest used to store and look up approval tokens."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class DecisionRecord:
    """Result of a decision. ``task_token`` and ``approval_token`` stay inside the callback Lambda or the task output."""

    task_token: str
    approval_token: str | None
    approver_sub: str


def _public(item: dict[str, Any]) -> dict[str, Any]:
    return {k: item[k] for k in PUBLIC_FIELDS if k in item}


def _is(error: ClientError, code: str) -> bool:
    return error.response.get("Error", {}).get("Code") == code


class ApprovalStore:
    """Reads and writes approval items with conditional updates, so a race has one winner."""

    def __init__(
        self,
        table: Any,
        clock: Callable[[], float] = time.time,
        request_ttl_seconds: int = DEFAULT_REQUEST_TTL,
        token_ttl_seconds: int = DEFAULT_TOKEN_TTL,
    ) -> None:
        """Create the store. ``table`` is a boto3 DynamoDB ``Table``."""
        self._t, self._clock, self._req_ttl, self._tok_ttl = table, clock, request_ttl_seconds, token_ttl_seconds

    def register(self, approval_request_id: str, task_token: str, tenant_id: str, requester_sub: str, subject_id: str, amount_usd: Decimal, reason: str) -> None:
        """Create a PENDING item. Repeating a registration for a still-pending item replaces its task token (Step Functions retry)."""
        now = int(self._clock())
        try:
            self._t.put_item(
                Item={
                    "approvalRequestId": approval_request_id,
                    "taskToken": task_token,
                    "tenantId": tenant_id,
                    "requesterSub": requester_sub,
                    "subjectId": subject_id,
                    "amountUsd": amount_usd,
                    "reason": reason,
                    "status": PENDING,
                    "createdAt": now,
                    "expiresAt": now + self._req_ttl,
                    "statusCreated": f"{PENDING}#{now:013d}",
                },
                ConditionExpression="attribute_not_exists(approvalRequestId) OR #s = :pending",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":pending": PENDING},
            )
        except ClientError as exc:
            if _is(exc, "ConditionalCheckFailedException"):
                raise ApprovalError("already_registered") from None
            raise

    def get_public(self, approval_request_id: str, tenant_id: str) -> dict[str, Any] | None:
        """Return the public fields of an item of ``tenant_id``, or None. Never returns a token."""
        item = self._t.get_item(Key={"approvalRequestId": approval_request_id}, ProjectionExpression=", ".join(f"#{i}" for i in range(len(PUBLIC_FIELDS) + 1)),
                                ExpressionAttributeNames={**{f"#{i}": f for i, f in enumerate(PUBLIC_FIELDS)}, f"#{len(PUBLIC_FIELDS)}": "tenantId"}).get("Item")
        if not item or item.get("tenantId") != tenant_id:
            return None
        return _public(item)

    def list_pending(self, tenant_id: str, exclude_requester: str) -> list[dict[str, Any]]:
        """List unexpired PENDING approvals of a tenant, except those the caller requested. No tokens."""
        now = int(self._clock())
        response = self._t.query(
            IndexName=TENANT_INDEX,
            KeyConditionExpression=Key("tenantId").eq(tenant_id) & Key("statusCreated").begins_with(f"{PENDING}#"),
        )
        return [
            _public(i) for i in response.get("Items", [])
            if i.get("requesterSub") != exclude_requester and int(i.get("expiresAt", 0)) > now
        ]

    def _task_token(self, approval_request_id: str, tenant_id: str, approver_sub: str) -> str:
        item = self._t.get_item(Key={"approvalRequestId": approval_request_id}, ConsistentRead=True).get("Item")
        now = int(self._clock())
        if (
            not item or item.get("tenantId") != tenant_id or item.get("status") != PENDING
            or item.get("requesterSub") == approver_sub or int(item.get("expiresAt", 0)) <= now
        ):
            raise ApprovalError("not_pending")
        return str(item["taskToken"])

    def task_token_for_heartbeat(self, approval_request_id: str, tenant_id: str, approver_sub: str) -> str:
        """Return the task token for a heartbeat, if the caller may act on this pending approval."""
        return self._task_token(approval_request_id, tenant_id, approver_sub)

    def decide(self, approval_request_id: str, approver_sub: str, tenant_id: str, approve: bool) -> DecisionRecord:
        """Record a decision once. Only a pending, unexpired item of the caller's tenant, requested by someone else, qualifies.

        Raises:
            ApprovalError: ``not_pending`` for every reason a decision is not allowed.
        """
        now = int(self._clock())
        token = secrets.token_urlsafe(32) if approve else None
        status = APPROVED if approve else REJECTED
        names = {"#s": "status"}
        values: dict[str, Any] = {
            ":pending": PENDING, ":new": status, ":tenant": tenant_id, ":by": approver_sub, ":now": now,
            ":sc": f"{status}#{now:013d}",
        }
        update = "SET #s = :new, decidedBy = :by, decidedAt = :now, statusCreated = :sc"
        if token:
            update += ", approvalTokenHash = :h, tokenExpiresAt = :te"
            values[":h"], values[":te"] = hash_token(token), now + self._tok_ttl
        try:
            response = self._t.update_item(
                Key={"approvalRequestId": approval_request_id},
                UpdateExpression=update,
                ConditionExpression="#s = :pending AND tenantId = :tenant AND requesterSub <> :by AND expiresAt > :now",
                ExpressionAttributeNames=names,
                ExpressionAttributeValues=values,
                ReturnValues="ALL_NEW",
            )
        except ClientError as exc:
            if _is(exc, "ConditionalCheckFailedException"):
                raise ApprovalError("not_pending") from None
            raise
        return DecisionRecord(task_token=str(response["Attributes"]["taskToken"]), approval_token=token, approver_sub=approver_sub)

    def revert_decision(self, approval_request_id: str, approver_sub: str) -> None:
        """Put a just-made decision back to PENDING (the callback to Step Functions failed transiently)."""
        now = int(self._clock())
        try:
            self._t.update_item(
                Key={"approvalRequestId": approval_request_id},
                UpdateExpression="SET #s = :pending, statusCreated = :sc REMOVE approvalTokenHash, tokenExpiresAt, decidedBy, decidedAt",
                ConditionExpression="decidedBy = :by AND attribute_not_exists(consumedAt)",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":pending": PENDING, ":by": approver_sub, ":sc": f"{PENDING}#{now:013d}"},
            )
        except ClientError as exc:
            if not _is(exc, "ConditionalCheckFailedException"):
                raise

    def mark_expired(self, approval_request_id: str) -> None:
        """Mark an item EXPIRED and drop any approval token (the workflow no longer waits for it)."""
        now = int(self._clock())
        try:
            self._t.update_item(
                Key={"approvalRequestId": approval_request_id},
                UpdateExpression="SET #s = :expired, statusCreated = :sc REMOVE approvalTokenHash, tokenExpiresAt",
                ConditionExpression="attribute_exists(approvalRequestId) AND attribute_not_exists(consumedAt)",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":expired": EXPIRED, ":sc": f"{EXPIRED}#{now:013d}"},
            )
        except ClientError as exc:
            if not _is(exc, "ConditionalCheckFailedException"):
                raise

    def consume_token(self, token: str, tenant_id: str, subject_id: str, amount_usd: Decimal) -> str:
        """Use an approval token once for ``subject_id`` and ``amount_usd``. Returns the approval request ID.

        The token must belong to the caller's tenant, match the subject and the exact amount,
        be APPROVED, unexpired, and unused. Every failure raises the same generic error.

        Raises:
            ApprovalError: ``invalid_approval``.
        """
        fail = ApprovalError("invalid_approval")
        if not isinstance(token, str) or not 20 <= len(token) <= 256:
            raise fail
        now = int(self._clock())
        items = self._t.query(IndexName=TOKEN_INDEX, KeyConditionExpression=Key("approvalTokenHash").eq(hash_token(token))).get("Items", [])
        if len(items) != 1:
            raise fail
        item = items[0]
        if (
            item.get("tenantId") != tenant_id or item.get("subjectId") != subject_id
            or Decimal(str(item.get("amountUsd"))) != Decimal(str(amount_usd))
            or item.get("status") != APPROVED or int(item.get("tokenExpiresAt", 0)) <= now or "consumedAt" in item
        ):
            raise fail
        try:
            self._t.update_item(
                Key={"approvalRequestId": item["approvalRequestId"]},
                UpdateExpression="SET consumedAt = :now",
                ConditionExpression="#s = :approved AND attribute_not_exists(consumedAt) AND approvalTokenHash = :h",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={":approved": APPROVED, ":now": now, ":h": hash_token(token)},
            )
        except ClientError as exc:
            if _is(exc, "ConditionalCheckFailedException"):
                raise fail from None
            raise
        return str(item["approvalRequestId"])
