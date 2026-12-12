"""API Lambda for the human approval card (API Gateway HTTP API, JWT authorizer, payload v2).

Routes:

* ``GET  /approvals/pending``                         list approvals the caller may decide
* ``POST /approvals/{approvalRequestId}/heartbeat``   keep a pending approval alive
* ``POST /approvals/{approvalRequestId}/decision``    ``{"decision": "APPROVE" | "REJECT", "reason": "..."}``

The Step Functions task token never leaves this Lambda. The caller names an approval by its
request ID, and this code looks the token up. Requests that contain a ``taskToken`` field are
refused, and no response or log line contains a token. The decision then goes to Step
Functions as ``SendTaskSuccess`` (with an approval token for the executor) or
``SendTaskFailure`` (error ``HitlRejected``).

Who may decide (fail closed on anything missing):
the JWT authorizer must have verified the token, the claims must carry ``sub`` and the tenant
claim, the scope ``hitl:approve`` must be present, the caller must belong to the approver group
(``cognito:groups``), the approval must belong to the caller's tenant, and the caller must not be the
person who requested it.

The group check is needed because a Cognito scope is granted to an app client, not to a user: every user who
signs in with that client can ask for the scope. The group is what separates an approver from other users.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal

import boto3
from botocore.exceptions import ClientError
from pydantic import BaseModel, ConfigDict, StringConstraints, ValidationError

from .approvals_store import ApprovalError, ApprovalStore

LOG = logging.getLogger("shield_hitl.callback")
APPROVER_SCOPE = "hitl:approve"
DEFAULT_APPROVER_GROUP = "approvers"
GROUPS_CLAIM = "cognito:groups"


def has_approver_scope(scopes: frozenset[str]) -> bool:
    """True for ``hitl:approve`` and for the same scope under a Cognito resource server (``<identifier>/hitl:approve``).

    A Cognito access token carries custom scopes as ``<resource server>/<scope>``, so an exact match would refuse
    every real approver. Only that one prefix form is accepted; ``evil-hitl:approve`` and ``hitl:approve-all`` are not.
    """
    return any(s == APPROVER_SCOPE or (s.endswith("/" + APPROVER_SCOPE) and s.count("/") == 1 and not s.startswith("/")) for s in scopes)
def parse_groups(raw: Any) -> frozenset[str]:
    """Read the ``cognito:groups`` claim.

    API Gateway passes a JSON array claim to the Lambda as a string such as ``[approvers admins]``. A list is
    accepted too. Cognito group names have no white space, so splitting on white space and commas is safe.
    Anything else gives no groups.
    """
    if isinstance(raw, list):
        return frozenset(g for g in raw if isinstance(g, str) and g)
    if isinstance(raw, str):
        return frozenset(g for g in re.split(r"[\s,]+", raw.strip().strip("[]")) if g)
    return frozenset()


def has_approver_group(groups: frozenset[str], required: str) -> bool:
    """True when ``required`` is one of the groups, compared exactly. An empty ``required`` never matches."""
    return bool(required) and required in groups


_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DEAD_TASK_CODES = {"TaskTimedOut", "TaskDoesNotExist", "InvalidToken"}
_HEADERS = {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
}
MAX_BODY_BYTES = 4096


class DecisionRequest(BaseModel):
    """Request body of the decision route. Any other field, including ``taskToken``, is refused."""

    model_config = ConfigDict(extra="forbid", strict=True)

    decision: Literal["APPROVE", "REJECT"]
    reason: Annotated[str, StringConstraints(max_length=500)] = ""


@dataclass(frozen=True)
class Caller:
    """The authenticated approver."""

    subject: str
    tenant_id: str
    scopes: frozenset[str]
    groups: frozenset[str] = frozenset()


def _response(status: int, body: Mapping[str, Any]) -> dict[str, Any]:
    return {"statusCode": status, "headers": dict(_HEADERS), "body": json.dumps(body, separators=(",", ":"), default=str)}


def caller_from_event(event: Mapping[str, Any], tenant_claim: str) -> Caller | None:
    """Read the caller from the API Gateway JWT authorizer context. Returns None if anything is missing."""
    try:
        jwt = event["requestContext"]["authorizer"]["jwt"]
        claims = jwt["claims"]
        subject, tenant = claims.get("sub"), claims.get(tenant_claim)
        if not isinstance(subject, str) or not subject or not isinstance(tenant, str) or not tenant:
            return None
        scopes: set[str] = set()
        raw = claims.get("scope")
        if isinstance(raw, str):
            scopes |= set(raw.split())
        listed = jwt.get("scopes")
        if isinstance(listed, list):
            scopes |= {s for s in listed if isinstance(s, str)}
        return Caller(subject, tenant, frozenset(scopes), parse_groups(claims.get(GROUPS_CLAIM)))
    except (KeyError, TypeError, AttributeError):
        return None


class CallbackHandler:
    """Handles the three routes."""

    def __init__(self, store: ApprovalStore, sfn: Any, tenant_claim: str = "tenant_id", approver_group: str = DEFAULT_APPROVER_GROUP) -> None:
        """Create the handler. ``sfn`` is a boto3 Step Functions client. Only members of ``approver_group`` may decide."""
        self._store, self._sfn, self._tenant_claim, self._approver_group = store, sfn, tenant_claim, approver_group

    def handle(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Route and answer one request. Never raises: unexpected errors become a generic 500."""
        try:
            return self._handle(event)
        except Exception as exc:  # noqa: BLE001 - fail closed: no detail to the caller, no token in the log
            LOG.error("callback failed", extra={"event": "callback_error", "error_type": type(exc).__name__})
            return _response(500, {"error": "internal_error"})

    def _handle(self, event: Mapping[str, Any]) -> dict[str, Any]:
        caller = caller_from_event(event, self._tenant_claim)
        if caller is None:
            return _response(401, {"error": "unauthorized"})
        if not has_approver_scope(caller.scopes) or not has_approver_group(caller.groups, self._approver_group):
            return _response(403, {"error": "forbidden"})
        route = event.get("routeKey", "")
        path_params = event.get("pathParameters") or {}
        if route == "GET /approvals/pending":
            return _response(200, {"approvals": self._store.list_pending(caller.tenant_id, caller.subject)})
        approval_id = path_params.get("approvalRequestId", "")
        if not isinstance(approval_id, str) or not _UUID.fullmatch(approval_id):
            return _response(400, {"error": "invalid_request"})
        if route == "POST /approvals/{approvalRequestId}/decision":
            return self._decision(event, caller, approval_id)
        if route == "POST /approvals/{approvalRequestId}/heartbeat":
            return self._heartbeat(caller, approval_id)
        return _response(404, {"error": "not_found"})

    def _body(self, event: Mapping[str, Any]) -> dict[str, Any] | None:
        raw = event.get("body")
        if not isinstance(raw, str) or len(raw) > MAX_BODY_BYTES * 2:
            return None
        if event.get("isBase64Encoded"):
            try:
                raw = base64.b64decode(raw, validate=True).decode("utf-8")
            except ValueError:
                return None
        try:
            data = json.loads(raw)
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def _heartbeat(self, caller: Caller, approval_id: str) -> dict[str, Any]:
        try:
            token = self._store.task_token_for_heartbeat(approval_id, caller.tenant_id, caller.subject)
        except ApprovalError:
            return _response(404, {"error": "not_found"})
        try:
            self._sfn.send_task_heartbeat(taskToken=token)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in _DEAD_TASK_CODES:
                self._store.mark_expired(approval_id)
                return _response(410, {"error": "expired"})
            raise
        return _response(200, {"approvalRequestId": approval_id, "status": "PENDING"})

    def _decision(self, event: Mapping[str, Any], caller: Caller, approval_id: str) -> dict[str, Any]:
        data = self._body(event)
        if data is None:
            return _response(400, {"error": "invalid_request"})
        try:
            request = DecisionRequest.model_validate(data)
        except ValidationError:
            return _response(400, {"error": "invalid_request"})
        if self._store.get_public(approval_id, caller.tenant_id) is None:
            return _response(404, {"error": "not_found"})
        approve = request.decision == "APPROVE"
        try:
            record = self._store.decide(approval_id, caller.subject, caller.tenant_id, approve)
        except ApprovalError:
            return _response(409, {"error": "not_decidable"})
        try:
            if approve:
                self._sfn.send_task_success(
                    taskToken=record.task_token,
                    output=json.dumps({"approvalToken": record.approval_token, "approvedBy": caller.subject}, separators=(",", ":")),
                )
            else:
                self._sfn.send_task_failure(taskToken=record.task_token, error="HitlRejected", cause=request.reason[:256] or "rejected")
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in _DEAD_TASK_CODES:
                self._store.mark_expired(approval_id)
                return _response(410, {"error": "expired"})
            self._store.revert_decision(approval_id, caller.subject)
            LOG.error("task callback failed", extra={"event": "callback_error", "error_type": "ClientError", "request_id": approval_id})
            return _response(502, {"error": "try_again"})
        LOG.info("approval decided", extra={"event": "approval_decided", "decision": request.decision, "request_id": approval_id, "tenant_id": caller.tenant_id})
        return _response(200, {"approvalRequestId": approval_id, "status": "APPROVED" if approve else "REJECTED"})


_HANDLER: CallbackHandler | None = None


def build_handler(env: Mapping[str, str], dynamodb: Any | None = None, sfn: Any | None = None) -> CallbackHandler:
    """Create the handler from environment variables (``APPROVALS_TABLE``, ``TENANT_CLAIM``, ``APPROVER_GROUP``)."""
    table = env.get("APPROVALS_TABLE", "").strip()
    if not table:
        raise RuntimeError("APPROVALS_TABLE is required")
    group = env.get("APPROVER_GROUP", DEFAULT_APPROVER_GROUP).strip()
    if not group:
        raise RuntimeError("APPROVER_GROUP must not be blank")
    store = ApprovalStore((dynamodb or boto3.resource("dynamodb")).Table(table))
    return CallbackHandler(store, sfn or boto3.client("stepfunctions"), env.get("TENANT_CLAIM", "tenant_id"), group)


def lambda_handler(event: dict[str, Any], context: Any, _build: Callable[..., CallbackHandler] = build_handler) -> dict[str, Any]:
    """Handle an API Gateway request."""
    global _HANDLER
    try:
        if _HANDLER is None:
            _HANDLER = _build(os.environ)
    except Exception:  # noqa: BLE001 - fail closed: a misconfigured deployment answers 503, with no detail
        return _response(503, {"error": "unavailable"})
    return _HANDLER.handle(event)
