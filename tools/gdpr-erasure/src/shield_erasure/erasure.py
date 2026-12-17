"""Erase one person's data from the stores of this stack, and keep an audit record that holds no personal data.

The stores that hold data keyed by a person are:

* AgentCore Memory: events (per actor and session) and the long-term records extracted from them, under the
  actor's namespace and under their quarantine namespace.
* The memory guard's baseline table (one item per tenant and actor) and its write-rate table.
* The approvals table of the human approval workflow: ``requesterSub`` and ``decidedBy``. These items are the
  record of a payment decision, so by default the identifier is replaced by a one-way marker and the item stays.

CloudWatch Logs cannot be erased per person. The stack logs identifiers and hashes, never raw prompts, and the
log groups expire by retention. The report says so instead of pretending.

Every step runs even if an earlier one fails, and a step that fails is reported. The audit record is keyed by
the request ID, so a retry after a partial failure continues the same request, and a finished request returns
its stored report. The audit record stores a SHA-256 of ``tenant#actor`` and counts, never the identifiers.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from collections.abc import Callable
from typing import Any

from boto3.dynamodb.conditions import Attr, Key
from botocore.exceptions import ClientError
from strands_agentcore_shield.errors import NamespaceError
from strands_agentcore_shield.memory_namespace import (
    quarantine_namespace,
    resolve_namespace,
    validate_value,
)

LOG = logging.getLogger("shield_erasure")

# The template of the memory guard (interceptors/memory-poisoning-guard config.py).
DEFAULT_NAMESPACE_TEMPLATE = "/tenants/{tenantId}/actors/{actorId}/"
APPROVAL_MODES = ("anonymize", "keep")
_REQUEST_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_MAX_ITEMS = 100_000  # a stop for a loop that never ends, not a limit on a person's data
_BATCH = 100  # BatchDeleteMemoryRecords takes up to 100 records

RUNNING = "RUNNING"
COMPLETED = "COMPLETED"
INCOMPLETE = "INCOMPLETE"


class ErasureError(Exception):
    """A request that cannot be run. ``code`` is a short machine-readable reason."""

    def __init__(self, code: str) -> None:
        """Keep the reason code; it is also the message."""
        super().__init__(code)
        self.code = code


def subject_hash(tenant_id: str, actor_id: str) -> str:
    """SHA-256 of ``tenant#actor``. Safe as an audit key only when actor IDs are opaque (a UUID, not an e-mail)."""
    return hashlib.sha256(f"{tenant_id}#{actor_id}".encode()).hexdigest()


def _marker(approval_request_id: str) -> str:
    """A one-way marker per approval. It differs per item, so "the requester is not the approver" still holds."""
    return "erased#" + hashlib.sha256(approval_request_id.encode()).hexdigest()[:16]


class Eraser:
    """Runs one erasure request against the stores. Every client is passed in, so tests need no AWS."""

    def __init__(
        self,
        *,
        memory: Any,
        memory_id: str,
        baseline_table: Any,
        rate_table: Any,
        audit_table: Any,
        approvals_table: Any | None = None,
        approvals_mode: str = "anonymize",
        namespace_template: str = DEFAULT_NAMESPACE_TEMPLATE,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Create the eraser.

        Args:
            memory: boto3 ``bedrock-agentcore`` data-plane client.
            memory_id: The AgentCore Memory to erase from.
            baseline_table: DynamoDB ``Table`` of the baseline embeddings (key ``pk``).
            rate_table: DynamoDB ``Table`` of the write-rate items (keys ``pk``, ``sk``).
            audit_table: DynamoDB ``Table`` of the erasure audit (key ``requestId``).
            approvals_table: DynamoDB ``Table`` of the approvals, or None when the workflow is not deployed.
            approvals_mode: ``anonymize`` replaces the person's identifier in approvals, ``keep`` leaves them.
            namespace_template: The memory namespace template the guard uses.
            clock: Seconds since the epoch.

        Raises:
            ErasureError: If ``approvals_mode`` is unknown.
        """
        if approvals_mode not in APPROVAL_MODES:
            raise ErasureError("invalid_approvals_mode")
        self._memory = memory
        self._memory_id = memory_id
        self._baseline = baseline_table
        self._rate = rate_table
        self._audit = audit_table
        self._approvals = approvals_table
        self._mode = approvals_mode
        self._template = namespace_template
        self._clock = clock

    # ---- the request -----------------------------------------------------------------------------

    def erase(self, tenant_id: str, actor_id: str, request_id: str) -> dict[str, Any]:
        """Erase the person's data and return the report.

        Returns:
            ``{"requestId", "subjectHash", "status", "steps", "replayed"}``. ``status`` is ``COMPLETED`` only if
            every step succeeded and a check afterwards found nothing left in Memory and the baseline table.

        Raises:
            ErasureError: ``invalid_request`` for an unsafe identifier, ``request_id_conflict`` if the request
                ID belongs to another person.
        """
        try:
            validate_value("tenantId", tenant_id)
            validate_value("actorId", actor_id)
            namespaces = [resolve_namespace(self._template, {"tenantId": tenant_id, "actorId": actor_id}), quarantine_namespace(tenant_id, actor_id)]
        except NamespaceError as exc:
            raise ErasureError("invalid_request") from exc
        if not isinstance(request_id, str) or not _REQUEST_ID.fullmatch(request_id):
            raise ErasureError("invalid_request")

        digest = subject_hash(tenant_id, actor_id)
        stored = self._open(request_id, digest, tenant_id)
        if stored is not None:
            return {**stored, "replayed": True}

        steps = [
            self._step("memory_events", lambda: self._erase_events(actor_id)),
            self._step("memory_records", lambda: self._erase_records(namespaces)),
            self._step("baseline", lambda: self._erase_baseline(tenant_id, actor_id)),
            self._step("write_rate", lambda: self._erase_rate(tenant_id, actor_id)),
            self._step("approvals", lambda: self._erase_approvals(tenant_id, actor_id)),
            self._step("verify", lambda: self._verify(tenant_id, actor_id, namespaces)),
            {
                "step": "cloudwatch_logs",
                "status": "not_erasable",
                "note": "Logs hold identifiers and hashes, not raw prompts. They cannot be erased per person and expire at the log group's retention.",
            },
        ]
        status = COMPLETED if all(s["status"] in ("done", "kept", "skipped", "not_erasable") for s in steps) else INCOMPLETE
        report = {"requestId": request_id, "subjectHash": digest, "status": status, "steps": steps}
        self._close(request_id, status, steps)
        LOG.info('{"event":"erasure","requestId":"%s","subjectHash":"%s","status":"%s"}', request_id, digest, status)
        return {**report, "replayed": False}

    # ---- the audit record --------------------------------------------------------------------------

    def _open(self, request_id: str, digest: str, tenant_id: str) -> dict[str, Any] | None:
        """Create the audit item, or find the one this request already has. Return the report of a finished request."""
        now = int(self._clock())
        try:
            self._audit.put_item(
                Item={"requestId": request_id, "subjectHash": digest, "tenantId": tenant_id, "status": RUNNING, "requestedAt": now, "attempts": 1},
                ConditionExpression="attribute_not_exists(requestId)",
            )
            return None
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise
        item = self._audit.get_item(Key={"requestId": request_id}, ConsistentRead=True).get("Item")
        if not item or item.get("subjectHash") != digest:
            raise ErasureError("request_id_conflict")
        if item.get("status") == COMPLETED:
            return {"requestId": request_id, "subjectHash": digest, "status": COMPLETED, "steps": item.get("steps", [])}
        self._audit.update_item(Key={"requestId": request_id}, UpdateExpression="SET attempts = if_not_exists(attempts, :z) + :one", ExpressionAttributeValues={":z": 0, ":one": 1})
        return None

    def _close(self, request_id: str, status: str, steps: list[dict[str, Any]]) -> None:
        self._audit.update_item(
            Key={"requestId": request_id},
            UpdateExpression="SET #s = :s, completedAt = :t, steps = :steps",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": status, ":t": int(self._clock()), ":steps": steps},
        )

    @staticmethod
    def _step(name: str, run: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        """Run one step. A failure is reported with the exception type only: messages can hold identifiers."""
        try:
            return {"step": name, **run()}
        except Exception as exc:  # noqa: BLE001 - every step must run, and the report says which one failed
            LOG.warning('{"event":"erasure_step_failed","step":"%s","error":"%s"}', name, type(exc).__name__)
            return {"step": name, "status": "failed", "error": type(exc).__name__}

    # ---- Memory ------------------------------------------------------------------------------------

    def _sessions(self, actor_id: str) -> list[str]:
        ids: list[str] = []
        token = None
        while True:
            kwargs: dict[str, Any] = {"memoryId": self._memory_id, "actorId": actor_id}
            if token:
                kwargs["nextToken"] = token
            page = self._memory.list_sessions(**kwargs)
            ids += [s["sessionId"] for s in page.get("sessionSummaries", [])]
            token = page.get("nextToken")
            if not token or len(ids) > _MAX_ITEMS:
                return ids

    def _events(self, actor_id: str, session_id: str) -> list[str]:
        ids: list[str] = []
        token = None
        while True:
            kwargs: dict[str, Any] = {"memoryId": self._memory_id, "actorId": actor_id, "sessionId": session_id, "includePayloads": False}
            if token:
                kwargs["nextToken"] = token
            page = self._memory.list_events(**kwargs)
            ids += [e["eventId"] for e in page.get("events", [])]
            token = page.get("nextToken")
            if not token or len(ids) > _MAX_ITEMS:
                return ids

    def _erase_events(self, actor_id: str) -> dict[str, Any]:
        deleted = 0
        for session_id in self._sessions(actor_id):
            for event_id in self._events(actor_id, session_id):
                self._memory.delete_event(memoryId=self._memory_id, actorId=actor_id, sessionId=session_id, eventId=event_id)
                deleted += 1
        return {"status": "done", "deleted": deleted}

    def _record_ids(self, namespace: str) -> list[str]:
        ids: list[str] = []
        token = None
        while True:
            kwargs: dict[str, Any] = {"memoryId": self._memory_id, "namespacePath": namespace}
            if token:
                kwargs["nextToken"] = token
            page = self._memory.list_memory_records(**kwargs)
            ids += [r["memoryRecordId"] for r in page.get("memoryRecordSummaries", [])]
            token = page.get("nextToken")
            if not token or len(ids) > _MAX_ITEMS:
                return ids

    def _erase_records(self, namespaces: list[str]) -> dict[str, Any]:
        ids = sorted({i for ns in namespaces for i in self._record_ids(ns)})
        deleted = failed = 0
        for start in range(0, len(ids), _BATCH):
            result = self._memory.batch_delete_memory_records(memoryId=self._memory_id, records=[{"memoryRecordId": i} for i in ids[start : start + _BATCH]])
            deleted += len(result.get("successfulRecords", []))
            failed += len(result.get("failedRecords", []))
        return {"status": "failed" if failed else "done", "deleted": deleted, "failed": failed}

    # ---- DynamoDB ----------------------------------------------------------------------------------

    def _erase_baseline(self, tenant_id: str, actor_id: str) -> dict[str, Any]:
        old = self._baseline.delete_item(Key={"pk": f"{tenant_id}#{actor_id}"}, ReturnValues="ALL_OLD").get("Attributes")
        return {"status": "done", "deleted": 1 if old else 0}

    def _erase_rate(self, tenant_id: str, actor_id: str) -> dict[str, Any]:
        key = f"{tenant_id}#{actor_id}"
        deleted = 0
        token = None
        while True:
            kwargs: dict[str, Any] = {"KeyConditionExpression": Key("pk").eq(key), "ProjectionExpression": "pk, sk", "ConsistentRead": True}
            if token:
                kwargs["ExclusiveStartKey"] = token
            page = self._rate.query(**kwargs)
            with self._rate.batch_writer() as batch:
                for item in page["Items"]:
                    batch.delete_item(Key={"pk": item["pk"], "sk": item["sk"]})
                    deleted += 1
            token = page.get("LastEvaluatedKey")
            if not token:
                return {"status": "done", "deleted": deleted}

    def _erase_approvals(self, tenant_id: str, actor_id: str) -> dict[str, Any]:
        if self._approvals is None:
            return {"status": "skipped", "note": "The approval workflow is not deployed."}
        if self._mode == "keep":
            return {"status": "kept", "note": "approvals_mode is keep: the approval records stay with the person's identifier."}
        match = Attr("tenantId").eq(tenant_id) & (Attr("requesterSub").eq(actor_id) | Attr("decidedBy").eq(actor_id))
        changed = 0
        token = None
        while True:
            kwargs: dict[str, Any] = {"FilterExpression": match, "ProjectionExpression": "approvalRequestId, requesterSub, decidedBy", "ConsistentRead": True}
            if token:
                kwargs["ExclusiveStartKey"] = token
            page = self._approvals.scan(**kwargs)
            for item in page["Items"]:
                changed += self._anonymize(item, actor_id)
            token = page.get("LastEvaluatedKey")
            if not token:
                return {"status": "done", "anonymized": changed}

    def _anonymize(self, item: dict[str, Any], actor_id: str) -> int:
        marker = _marker(str(item["approvalRequestId"]))
        sets, values = [], {}
        for field in ("requesterSub", "decidedBy"):
            if item.get(field) == actor_id:
                sets.append(f"{field} = :{field}")
                values[f":{field}"] = marker
        if not sets:
            return 0
        try:
            self._approvals.update_item(
                Key={"approvalRequestId": item["approvalRequestId"]},
                UpdateExpression="SET " + ", ".join(sets),
                ConditionExpression="attribute_exists(approvalRequestId)",
                ExpressionAttributeValues=values,
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
                raise
            return 0
        return 1

    # ---- the check afterwards ------------------------------------------------------------------------

    def _verify(self, tenant_id: str, actor_id: str, namespaces: list[str]) -> dict[str, Any]:
        """Look again. Memory extraction can be asynchronous, so a record that appears later shows here, not in silence."""
        events = sum(len(self._events(actor_id, s)) for s in self._sessions(actor_id))
        records = len({i for ns in namespaces for i in self._record_ids(ns)})
        baseline = 1 if self._baseline.get_item(Key={"pk": f"{tenant_id}#{actor_id}"}, ConsistentRead=True).get("Item") else 0
        remaining = {"events": events, "records": records, "baseline": baseline}
        return {"status": "failed" if any(remaining.values()) else "done", "remaining": remaining}
