"""Lambda entrypoint: ``memory_poisoning_guard.handler.lambda_handler`` (Gateway REQUEST interceptor)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

import boto3
from strands_agentcore_shield.gateway_interceptor import (
    GuardResult,
    RequestContext,
    run_request_chain,
)
from strands_agentcore_shield.titan_drift import TitanV2DriftScorer

from .config import MemoryGuardConfig
from .guard import MemoryPoisoningGuard
from .stores import BaselineStore, DynamoWriteRateTracker, SnsAlertSink

_GUARD: MemoryPoisoningGuard | None = None


def build_guard(env: Mapping[str, str]) -> MemoryPoisoningGuard:
    """Create the guard with real AWS clients. Makes no network call."""
    cfg = MemoryGuardConfig.from_env(env)
    dynamodb = boto3.resource("dynamodb")
    tracker = DynamoWriteRateTracker(dynamodb.Table(cfg.rate_table), cfg.rate_window_seconds, cfg.rate_expected)
    scorer = TitanV2DriftScorer(
        boto3.client("bedrock-runtime"), rate_tracker=tracker, saturation_distance=cfg.saturation_distance
    )
    return MemoryPoisoningGuard(
        cfg,
        scorer,
        BaselineStore(dynamodb.Table(cfg.baseline_table)),
        SnsAlertSink(boto3.client("sns"), cfg.alert_topic_arn),
    )


def get_guard() -> MemoryPoisoningGuard:
    """Return the shared guard, building it on first use. A bad configuration raises each time."""
    global _GUARD
    if _GUARD is None:
        _GUARD = build_guard(os.environ)
    return _GUARD


def guard(ctx: RequestContext) -> GuardResult:
    """Chain-compatible wrapper, so a build failure becomes a block response."""
    return get_guard()(ctx)


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    """Handle a REQUEST interceptor invocation. Fails closed."""
    return run_request_chain(event, [guard])
