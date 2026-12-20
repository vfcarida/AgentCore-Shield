"""Synthetic data for the demo tables, and table definitions for tests and local setups.

Everything here is invented. Two tenants exist so that tenant isolation can be shown:
``tenant-a`` (the demo tenant) and ``tenant-b``.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from shield_hitl.approvals_store import table_definition

TABLE_KEYS = {
    "customers": "customerId", "orders": "orderId", "claims": "claimId", "issues": "issueId", "repo": "repoPath",
}

CUSTOMERS = [
    {"customerId": "cust-1001", "tenantId": "tenant-a", "name": "Alex Demo", "email": "alex@example.test",
     "ssn": "123-45-" + "6789", "cardNumber": "4111 1111 " + "1111 1111", "notes": "Prefers email."},
    {"customerId": "cust-2001", "tenantId": "tenant-b", "name": "Robin Other", "email": "robin@example.test",
     "ssn": "234-56-" + "7890", "cardNumber": "5555 5555 " + "5555 4444", "notes": "Other tenant."},
]
ORDERS = [
    {"orderId": "order-3001", "tenantId": "tenant-a", "customerId": "cust-1001", "totalUsd": Decimal("120.00"), "refundedUsd": Decimal(0)},
    {"orderId": "order-3002", "tenantId": "tenant-a", "customerId": "cust-1001", "totalUsd": Decimal("1000.00"), "refundedUsd": Decimal(0)},
    {"orderId": "order-4001", "tenantId": "tenant-b", "customerId": "cust-2001", "totalUsd": Decimal("500.00"), "refundedUsd": Decimal(0)},
]
# ``claimText`` is what the compliance check reads (policy-auditor___check_claim_compliance). The model never
# supplies it.
CLAIMS = [
    {"claimId": "claim-2001", "tenantId": "tenant-a", "status": "PENDING_REVIEW", "amountUsd": Decimal("120.00"),
     "claimText": "Refund of 120 USD for order order-3001, purchased 12 days ago. The item was returned unused."},
    {"claimId": "claim-2002", "tenantId": "tenant-a", "status": "PENDING_REVIEW", "amountUsd": Decimal("900.00"),
     "claimText": "Refund of 900 USD for order order-3002, purchased 20 days ago. The item was returned."},
    {"claimId": "claim-2003", "tenantId": "tenant-a", "status": "PENDING_REVIEW", "amountUsd": Decimal("400.00"),
     "claimText": "Refund of 400 USD for order order-3002, purchased 45 days ago. The item was not returned."},
    {"claimId": "claim-4001", "tenantId": "tenant-b", "status": "PENDING_REVIEW", "amountUsd": Decimal("300.00"),
     "claimText": "Refund of 300 USD for order order-4001, purchased 5 days ago. The item was returned."},
]
ISSUES = [
    {"issueId": "issue-100", "title": "Docs typo", "body": "There is a typo on the install page."},
]
SEEDS = {"customers": CUSTOMERS, "orders": ORDERS, "claims": CLAIMS, "issues": ISSUES}


def create_tables(dynamodb: Any, names: dict[str, str]) -> None:
    """Create the six tables. ``names`` maps customers, orders, claims, issues, repo, approvals to table names."""
    for key, pk in TABLE_KEYS.items():
        dynamodb.create_table(
            TableName=names[key],
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": pk, "AttributeType": "S"}],
            KeySchema=[{"AttributeName": pk, "KeyType": "HASH"}],
        )
    dynamodb.create_table(**table_definition(names["approvals"]))


def seed_tables(dynamodb: Any, names: dict[str, str]) -> None:
    """Write the synthetic items into the tables."""
    for key, items in SEEDS.items():
        table = dynamodb.Table(names[key])
        for item in items:
            table.put_item(Item=item)
