"""Lambda invoked by the state machine's ``.waitForTaskToken`` task.

It stores the Step Functions task token in the approvals table and tells approvers that an
approval is waiting. The notification carries the approval request ID and display fields
only. The task token is never put in a notification, a log line, or the return value.

Environment: ``APPROVALS_TABLE`` (required), ``APPROVAL_TOPIC_ARN`` (optional SNS topic).
"""

from __future__ import annotations

import json
import logging
import os
from decimal import Decimal
from typing import Annotated, Any

import boto3
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from strands_agentcore_shield.errors import SecurityConfigurationError

from .approvals_store import ApprovalStore

LOG = logging.getLogger("shield_hitl.register")
Identifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")]
ApprovalId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")]


class RegisterEvent(BaseModel):
    """Input from the state machine. Unknown fields are refused."""

    model_config = ConfigDict(extra="forbid")

    taskToken: str = Field(min_length=20, max_length=4096, repr=False)
    approvalRequestId: ApprovalId
    tenantId: Identifier
    requesterSub: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    subjectId: Identifier
    amountUsd: Decimal = Field(gt=0, le=Decimal("10000000"), max_digits=12, decimal_places=2)
    reason: Annotated[str, StringConstraints(max_length=1000)] = ""


def register(event: dict[str, Any], store: ApprovalStore, sns: Any | None, topic_arn: str | None) -> dict[str, Any]:
    """Validate ``event``, store the approval, and notify. Returns a result that has no token."""
    parsed = RegisterEvent.model_validate(event)
    store.register(
        parsed.approvalRequestId, parsed.taskToken, parsed.tenantId, parsed.requesterSub,
        parsed.subjectId, parsed.amountUsd, parsed.reason,
    )
    if sns is not None and topic_arn:
        sns.publish(
            TopicArn=topic_arn,
            Subject="AgentCore Shield: approval requested",
            Message=json.dumps(
                {
                    "event": "approval_requested",
                    "approvalRequestId": parsed.approvalRequestId,
                    "tenantId": parsed.tenantId,
                    "subjectId": parsed.subjectId,
                    "amountUsd": str(parsed.amountUsd),
                },
                separators=(",", ":"),
            ),
        )
    LOG.info("approval registered", extra={"event": "approval_registered", "request_id": parsed.approvalRequestId, "tenant_id": parsed.tenantId})
    return {"registered": True, "approvalRequestId": parsed.approvalRequestId}


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Handle the state machine task."""
    table = os.environ.get("APPROVALS_TABLE", "").strip()
    if not table:
        raise SecurityConfigurationError("APPROVALS_TABLE is required")
    topic = os.environ.get("APPROVAL_TOPIC_ARN", "").strip() or None
    sns = boto3.client("sns") if topic else None
    return register(event, ApprovalStore(boto3.resource("dynamodb").Table(table)), sns, topic)
