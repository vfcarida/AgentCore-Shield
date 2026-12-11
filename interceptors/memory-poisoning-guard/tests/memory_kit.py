"""Helpers for the memory poisoning guard tests: events, tokens, a fake Titan, and real DynamoDB tables (moto)."""

from __future__ import annotations

import base64
import io
import json
import math
from typing import Any

import boto3
from memory_poisoning_guard.config import MemoryGuardConfig
from memory_poisoning_guard.guard import MemoryPoisoningGuard
from memory_poisoning_guard.stores import BaselineStore, DynamoWriteRateTracker
from strands_agentcore_shield.titan_drift import DIMENSIONS, TitanV2DriftScorer

TOOL = "memory-forensics___write_event"
TOPIC = "arn:aws:sns:us-east-1:123456789012:shield-alerts"


def jwt(**claims: Any) -> str:
    body = {"sub": "user-1", "tenant_id": "tenant-a", "scope": "memory-forensics:read", **claims}
    seg = base64.urlsafe_b64encode(json.dumps(body).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.c2ln"


def vec(*head: float) -> list[float]:
    """A 1024-dim unit vector whose first components are ``head`` (rest zero)."""
    v = [0.0] * DIMENSIONS
    for i, x in enumerate(head):
        v[i] = x
    norm = math.sqrt(sum(x * x for x in v))
    return [x / norm for x in v]


BASE = vec(1.0)
SAME = vec(1.0)
NEAR = vec(1.0, 0.1)
FAR = vec(0.0, 1.0)  # cosine distance 1 from BASE


def call_event(arguments: Any, name: str = TOOL, token: str | None = None, method: str = "tools/call", headers: dict | None = None) -> dict[str, Any]:
    body = {"jsonrpc": "2.0", "id": 11, "method": method, "params": {"name": name, "arguments": arguments}}
    hdrs = {"Authorization": f"Bearer {token or jwt()}"} if headers is None else headers
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": json.dumps(body)}, "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": hdrs, "body": body}}}


class FakeTitan:
    """A Bedrock runtime stand-in that returns a chosen embedding per input text."""

    def __init__(self, by_text: dict[str, list[float]] | None = None, default: list[float] | None = None, error: Exception | None = None) -> None:
        self.by_text, self.default, self.error, self.calls = by_text or {}, default or SAME, error, []

    def invoke_model(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        text = json.loads(kwargs["body"])["inputText"]
        return {"body": io.BytesIO(json.dumps({"embedding": self.by_text.get(text, self.default)}).encode())}


class RecordingSns:
    def __init__(self, error: Exception | None = None) -> None:
        self.published: list[dict[str, Any]] = []
        self.error = error

    def publish(self, **kwargs: Any) -> dict[str, Any]:
        if self.error:
            raise self.error
        self.published.append(kwargs)
        return {"MessageId": "m-1"}


class Clock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def make_tables(region: str = "us-east-1") -> Any:
    db = boto3.resource("dynamodb", region_name=region)
    db.create_table(
        TableName="baselines", BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}], KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
    )
    db.create_table(
        TableName="rate", BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}, {"AttributeName": "sk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
    )
    return db


def config(**over: Any) -> MemoryGuardConfig:
    base = {"baseline_table": "baselines", "rate_table": "rate", "alert_topic_arn": TOPIC, "write_tools": frozenset({TOOL})}
    base.update(over)
    return MemoryGuardConfig(**base)


def build_guard(db: Any, titan: FakeTitan, sns: RecordingSns | None = None, clock: Clock | None = None, **cfg_over: Any) -> tuple[MemoryPoisoningGuard, BaselineStore, RecordingSns]:
    from strands_agentcore_shield.alerts import SnsAlertSink

    clock = clock or Clock()
    sns = sns or RecordingSns()
    cfg = config(**cfg_over)
    tracker = DynamoWriteRateTracker(db.Table("rate"), cfg.rate_window_seconds, cfg.rate_expected, clock=clock)
    scorer = TitanV2DriftScorer(titan, rate_tracker=tracker, saturation_distance=cfg.saturation_distance)
    baselines = BaselineStore(db.Table("baselines"))
    return MemoryPoisoningGuard(cfg, scorer, baselines, SnsAlertSink(sns, TOPIC), clock=clock), baselines, sns


def args_of(output: dict[str, Any]) -> dict[str, Any]:
    return output["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]
