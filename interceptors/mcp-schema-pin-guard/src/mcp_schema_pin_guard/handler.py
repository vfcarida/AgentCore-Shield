"""Lambda entrypoint: ``mcp_schema_pin_guard.handler.lambda_handler`` (Gateway REQUEST interceptor).

Environment: ``GATEWAY_ID`` (required), ``PIN_STORE`` (``ssm`` or ``dynamodb``),
``PIN_SSM_PARAMETER`` or ``PIN_TABLE``, and optional ``ALERT_TOPIC_ARN``, ``TENANT_CLAIM``,
``PIN_CACHE_SECONDS``, ``SCHEMA_CACHE_SECONDS``.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from typing import Any

import boto3
from strands_agentcore_shield.alerts import SnsAlertSink
from strands_agentcore_shield.errors import SecurityConfigurationError
from strands_agentcore_shield.gateway_interceptor import (
    GuardResult,
    RequestContext,
    run_request_chain,
)

from .guard import SchemaPinGuard
from .pins import PinStore, dynamodb_loader, ssm_loader
from .schema_source import GatewayTargetSchemaSource

_GUARD: SchemaPinGuard | None = None


def build_guard(env: Mapping[str, str]) -> SchemaPinGuard:
    """Create the guard with real AWS clients. Makes no network call."""
    gateway_id = env.get("GATEWAY_ID", "").strip()
    gateway_name = env.get("GATEWAY_NAME", "").strip()
    store = env.get("PIN_STORE", "").strip().lower()
    if not gateway_id and not gateway_name:
        raise SecurityConfigurationError("GATEWAY_ID or GATEWAY_NAME is required")
    buckets = [b.strip() for b in env.get("TOOL_SCHEMA_BUCKETS", "").split(",") if b.strip()]
    if store == "ssm" and env.get("PIN_SSM_PARAMETER"):
        loader = ssm_loader(boto3.client("ssm"), env["PIN_SSM_PARAMETER"])
    elif store == "dynamodb" and env.get("PIN_TABLE"):
        loader = dynamodb_loader(boto3.resource("dynamodb").Table(env["PIN_TABLE"]))
    else:
        raise SecurityConfigurationError("PIN_STORE must be 'ssm' with PIN_SSM_PARAMETER or 'dynamodb' with PIN_TABLE")
    topic = env.get("ALERT_TOPIC_ARN", "").strip()
    return SchemaPinGuard(
        PinStore(loader, ttl_seconds=float(env.get("PIN_CACHE_SECONDS", "60"))),
        GatewayTargetSchemaSource(
            boto3.client("bedrock-agentcore-control"),
            gateway_id,
            ttl_seconds=float(env.get("SCHEMA_CACHE_SECONDS", "30")),
            gateway_name=gateway_name or None,
            s3_client=boto3.client("s3") if buckets else None,
            allowed_schema_buckets=buckets,
        ),
        SnsAlertSink(boto3.client("sns"), topic) if topic else None,
        tenant_claim=env.get("TENANT_CLAIM", "tenant_id"),
    )


def get_guard() -> SchemaPinGuard:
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
