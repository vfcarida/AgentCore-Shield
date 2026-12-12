"""Helpers for the human-approval tests: a real approvals table (moto), a Step Functions stub, and API events."""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Any

import boto3
from botocore.exceptions import ClientError
from shield_hitl.approvals_store import ApprovalStore, table_definition

APPROVAL_ID = "0f9c3a1e-1b2d-4c3e-8f4a-5b6c7d8e9f01"
OTHER_ID = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
TASK_TOKEN = "AQCEAAAAKgAAAAMAAAAA" + "B" * 120  # synthetic Step Functions task token


class Clock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def make_store(clock: Clock | None = None) -> tuple[Any, ApprovalStore, Clock]:
    clock = clock or Clock()
    db = boto3.resource("dynamodb", region_name="us-east-1")
    db.create_table(**table_definition("approvals"))
    return db, ApprovalStore(db.Table("approvals"), clock=clock), clock


def register(store: ApprovalStore, approval_id: str = APPROVAL_ID, tenant: str = "tenant-a", requester: str = "requester-1", subject: str = "order-3002", amount: str = "900.00", task_token: str = TASK_TOKEN) -> None:
    store.register(approval_id, task_token, tenant, requester, subject, Decimal(amount), "large refund")


def client_error(code: str, operation: str = "SendTaskSuccess") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "synthetic"}}, operation)


class FakeSfn:
    """A Step Functions client stand-in. ``fail`` maps a method name to an error code to raise."""

    def __init__(self, fail: dict[str, str] | None = None) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail = fail or {}

    def _call(self, name: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        self.calls.append((name, kwargs))
        if name in self.fail:
            raise client_error(self.fail[name], name)
        return {}

    def send_task_success(self, **kw: Any) -> dict[str, Any]:
        return self._call("send_task_success", kw)

    def send_task_failure(self, **kw: Any) -> dict[str, Any]:
        return self._call("send_task_failure", kw)

    def send_task_heartbeat(self, **kw: Any) -> dict[str, Any]:
        return self._call("send_task_heartbeat", kw)


def api_event(route: str, approval_id: str | None = None, body: Any = None, sub: str | None = "approver-1", tenant: str | None = "tenant-a", scope: str | None = "hitl:approve", raw_body: str | None = None, with_auth: bool = True, groups: Any = "[approvers]") -> dict[str, Any]:
    claims: dict[str, Any] = {}
    if sub is not None:
        claims["sub"] = sub
    if tenant is not None:
        claims["tenant_id"] = tenant
    if scope is not None:
        claims["scope"] = scope
    if groups is not None:
        claims["cognito:groups"] = groups
    event: dict[str, Any] = {"routeKey": route, "pathParameters": {"approvalRequestId": approval_id} if approval_id else {}}
    if with_auth:
        event["requestContext"] = {"authorizer": {"jwt": {"claims": claims}}}
    if raw_body is not None:
        event["body"] = raw_body
    elif body is not None:
        event["body"] = json.dumps(body)
    return event


DECISION = "POST /approvals/{approvalRequestId}/decision"
HEARTBEAT = "POST /approvals/{approvalRequestId}/heartbeat"
PENDING = "GET /approvals/pending"
