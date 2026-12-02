"""DynamoDB-backed state for the memory poisoning guard: baseline embeddings and write rate."""

from __future__ import annotations

import logging
import time
import uuid
from array import array
from collections.abc import Callable, Sequence
from typing import Any

from boto3.dynamodb.conditions import Key

from strands_agentcore_shield.alerts import SnsAlertSink  # noqa: F401 - re-exported
from strands_agentcore_shield.titan_drift import DIMENSIONS, write_rate_signal

LOG = logging.getLogger("memory_poisoning_guard")


class BaselineStore:
    """Per-actor baseline embedding: an exponential moving average of allowed writes.

    The item key is ``<tenantId>#<actorId>``. The vector is stored as 1024 little-endian
    float32 values (4 KB). Only writes that were allowed move the baseline.
    """

    def __init__(self, table: Any) -> None:
        """Create the store. ``table`` is a boto3 DynamoDB ``Table``."""
        self._table = table

    @staticmethod
    def _key(tenant_id: str, actor_id: str) -> str:
        return f"{tenant_id}#{actor_id}"

    def get(self, tenant_id: str, actor_id: str) -> list[float] | None:
        """Return the baseline or None for an actor with no history."""
        item = self._table.get_item(Key={"pk": self._key(tenant_id, actor_id)}, ConsistentRead=True).get("Item")
        if not item:
            return None
        values = array("f")
        values.frombytes(bytes(item["embedding"].value if hasattr(item["embedding"], "value") else item["embedding"]))
        return list(values) if len(values) == DIMENSIONS else None

    def update(self, tenant_id: str, actor_id: str, embedding: Sequence[float], alpha: float) -> None:
        """Move the baseline toward ``embedding`` by ``alpha`` (or set it if there is none)."""
        current = self.get(tenant_id, actor_id)
        merged = list(embedding) if current is None else [(1 - alpha) * c + alpha * e for c, e in zip(current, embedding, strict=True)]
        self._table.put_item(
            Item={
                "pk": self._key(tenant_id, actor_id),
                "embedding": array("f", merged).tobytes(),
                "updatedAt": int(time.time()),
            }
        )


class DynamoWriteRateTracker:
    """Sliding-window write counter in DynamoDB.

    Each write adds an item ``(pk=<actor key>, sk=<epoch ms>#<uuid>)`` with a TTL, then counts
    the items in the window with a consistent query. The signal is the same formula as the
    in-memory tracker: 0 up to the expected count, 1 at four times it. Denied and quarantined
    attempts count too.
    """

    def __init__(
        self,
        table: Any,
        window_seconds: float,
        expected_per_window: float,
        clock: Callable[[], float] = time.time,
        ttl_grace_seconds: int = 300,
    ) -> None:
        """Create the tracker. ``table`` has string keys ``pk`` and ``sk`` and TTL attribute ``ttl``."""
        self._table = table
        self._window = window_seconds
        self._expected = expected_per_window
        self._clock = clock
        self._grace = ttl_grace_seconds

    def record(self, actor_key: str) -> float:
        """Record one write for ``actor_key`` and return the 0 to 1 write-rate signal."""
        now = self._clock()
        now_ms = int(now * 1000)
        self._table.put_item(
            Item={"pk": actor_key, "sk": f"{now_ms:016d}#{uuid.uuid4().hex}", "ttl": int(now + self._window + self._grace)}
        )
        start = f"{int((now - self._window) * 1000):016d}"
        count, token = 0, None
        while True:
            kwargs: dict[str, Any] = {
                "KeyConditionExpression": Key("pk").eq(actor_key) & Key("sk").gte(start),
                "Select": "COUNT",
                "ConsistentRead": True,
            }
            if token:
                kwargs["ExclusiveStartKey"] = token
            page = self._table.query(**kwargs)
            count += page["Count"]
            token = page.get("LastEvaluatedKey")
            if not token:
                return write_rate_signal(count, self._expected)
