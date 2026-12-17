"""Helpers for the erasure tests: real DynamoDB tables (moto) and a fake AgentCore Memory data-plane client."""
from __future__ import annotations

from typing import Any

import boto3
from shield_erasure import Eraser

TENANT = "tenant-a"
ACTOR = "11111111-2222-4333-8444-555555555555"
OTHER = "99999999-2222-4333-8444-555555555555"
REQUEST = "req-0001"
NS = f"/tenants/{TENANT}/actors/{ACTOR}/"
QNS = f"/quarantine/{TENANT}/{ACTOR}/"


class FakeMemory:
    """The calls of ``bedrock-agentcore`` that the eraser makes, with pages of two so that paging is exercised."""

    PAGE = 2

    def __init__(self) -> None:
        self.events: dict[tuple[str, str], list[str]] = {}  # (actor, session) -> event ids
        self.records: dict[str, str] = {}  # record id -> namespace
        self.fail_records: set[str] = set()
        self.recreate_records = False  # a record that the extraction adds after the delete
        self.deleted_events: list[tuple[str, str, str]] = []
        self.calls: list[str] = []

    def _page(self, items: list[Any], token: str | None) -> tuple[list[Any], str | None]:
        start = int(token or 0)
        nxt = start + self.PAGE
        return items[start:nxt], (str(nxt) if nxt < len(items) else None)

    def list_sessions(self, memoryId: str, actorId: str, nextToken: str | None = None) -> dict[str, Any]:
        self.calls.append("list_sessions")
        ids = sorted({s for (a, s), ev in self.events.items() if a == actorId and ev})
        page, token = self._page(ids, nextToken)
        return {"sessionSummaries": [{"sessionId": s} for s in page], **({"nextToken": token} if token else {})}

    def list_events(self, memoryId: str, actorId: str, sessionId: str, includePayloads: bool = True, nextToken: str | None = None) -> dict[str, Any]:
        assert includePayloads is False, "payloads must not be fetched: they are the personal data"
        page, token = self._page(list(self.events.get((actorId, sessionId), [])), nextToken)
        return {"events": [{"eventId": e} for e in page], **({"nextToken": token} if token else {})}

    def delete_event(self, memoryId: str, actorId: str, sessionId: str, eventId: str) -> dict[str, Any]:
        self.events[(actorId, sessionId)].remove(eventId)
        self.deleted_events.append((actorId, sessionId, eventId))
        return {"eventId": eventId}

    def list_memory_records(self, memoryId: str, namespacePath: str, nextToken: str | None = None) -> dict[str, Any]:
        ids = sorted(i for i, ns in self.records.items() if ns.startswith(namespacePath))
        page, token = self._page(ids, nextToken)
        return {"memoryRecordSummaries": [{"memoryRecordId": i} for i in page], **({"nextToken": token} if token else {})}

    def batch_delete_memory_records(self, memoryId: str, records: list[dict[str, str]]) -> dict[str, Any]:
        assert len(records) <= 100
        ok, bad = [], []
        for r in records:
            rid = r["memoryRecordId"]
            if rid in self.fail_records:
                bad.append({"memoryRecordId": rid})
            else:
                self.records.pop(rid, None)
                ok.append({"memoryRecordId": rid})
        if self.recreate_records:
            self.records["late-record"] = NS
        return {"successfulRecords": ok, "failedRecords": bad}


def make_tables() -> dict[str, Any]:
    db = boto3.resource("dynamodb", region_name="us-east-1")
    pk = [{"AttributeName": "pk", "AttributeType": "S"}]
    db.create_table(TableName="baseline", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=pk, KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}])
    db.create_table(
        TableName="rate", BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[*pk, {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
    )
    rid = [{"AttributeName": "approvalRequestId", "AttributeType": "S"}]
    db.create_table(TableName="approvals", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=rid, KeySchema=[{"AttributeName": "approvalRequestId", "KeyType": "HASH"}])
    db.create_table(TableName="audit", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "requestId", "AttributeType": "S"}], KeySchema=[{"AttributeName": "requestId", "KeyType": "HASH"}])
    return {n: db.Table(n) for n in ("baseline", "rate", "approvals", "audit")}


def seed(memory: FakeMemory, tables: dict[str, Any]) -> None:
    """Data for ACTOR (5 events in 3 sessions, 3 records, baseline, 3 rate items, 2 approvals) and for OTHER."""
    for sess, n in (("s1", 2), ("s2", 2), ("s3", 1)):
        memory.events[(ACTOR, sess)] = [f"{sess}-e{i}" for i in range(n)]
    memory.events[(OTHER, "o1")] = ["o1-e0", "o1-e1"]
    memory.records.update({"r1": NS, "r2": NS + "incidents/s1/", "r3": QNS, "other-r": f"/tenants/{TENANT}/actors/{OTHER}/"})
    tables["baseline"].put_item(Item={"pk": f"{TENANT}#{ACTOR}", "embedding": b"\x00" * 8})
    tables["baseline"].put_item(Item={"pk": f"{TENANT}#{OTHER}", "embedding": b"\x00" * 8})
    for i in range(3):
        tables["rate"].put_item(Item={"pk": f"{TENANT}#{ACTOR}", "sk": f"{i:016d}#x", "ttl": 1})
    tables["rate"].put_item(Item={"pk": f"{TENANT}#{OTHER}", "sk": "0000000000000001#x", "ttl": 1})
    tables["approvals"].put_item(Item={"approvalRequestId": "a1", "tenantId": TENANT, "requesterSub": ACTOR, "decidedBy": OTHER, "amountUsd": 300, "status": "APPROVED"})
    tables["approvals"].put_item(Item={"approvalRequestId": "a2", "tenantId": TENANT, "requesterSub": OTHER, "decidedBy": ACTOR, "amountUsd": 400, "status": "APPROVED"})
    tables["approvals"].put_item(Item={"approvalRequestId": "a3", "tenantId": TENANT, "requesterSub": OTHER, "amountUsd": 500, "status": "PENDING"})
    tables["approvals"].put_item(Item={"approvalRequestId": "a4", "tenantId": "tenant-b", "requesterSub": ACTOR, "amountUsd": 100, "status": "PENDING"})


def make_eraser(memory: FakeMemory, tables: dict[str, Any], **kwargs: Any) -> Eraser:
    return Eraser(
        memory=memory, memory_id="mem-1", baseline_table=tables["baseline"], rate_table=tables["rate"],
        audit_table=tables["audit"], approvals_table=kwargs.pop("approvals_table", tables["approvals"]), clock=lambda: 1_700_000_000.0, **kwargs,
    )
