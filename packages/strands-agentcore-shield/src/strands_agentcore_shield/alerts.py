"""Security alerts to SNS. Alerts carry identifiers and hashes only, never raw content or tokens."""

from __future__ import annotations

import json
import logging
from typing import Any

LOG = logging.getLogger("shield.alerts")


class SnsAlertSink:
    """Publishes security alerts to SNS. Best effort: a publish failure never changes a decision."""

    def __init__(self, client: Any, topic_arn: str) -> None:
        """Create the sink. ``client`` is a boto3 SNS client."""
        self._client = client
        self._topic = topic_arn

    def publish(self, alert: dict[str, Any]) -> bool:
        """Send ``alert``. Returns False if publishing failed (the failure is logged)."""
        try:
            self._client.publish(
                TopicArn=self._topic,
                Subject=f"AgentCore Shield: {alert.get('event', 'alert')}"[:100],
                Message=json.dumps(alert, separators=(",", ":"), default=str),
                MessageAttributes={"severity": {"DataType": "String", "StringValue": str(alert.get("severity", "HIGH"))}},
            )
            return True
        except Exception as exc:  # noqa: BLE001 - the block still applies; the failure is logged
            LOG.error("alert publish failed", extra={"event": "alert_failed", "error_type": type(exc).__name__})
            return False
