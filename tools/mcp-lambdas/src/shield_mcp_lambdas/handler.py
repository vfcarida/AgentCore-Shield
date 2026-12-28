"""Lambda entrypoint: ``shield_mcp_lambdas.handler.lambda_handler`` (one Lambda behind all six Gateway targets).

The Gateway passes the tool arguments as the event and the qualified tool name
(``<target>___<tool>``) in ``context.client_context.custom["bedrockAgentCoreToolName"]``.

Environment: ``CUSTOMERS_TABLE``, ``ORDERS_TABLE``, ``CLAIMS_TABLE``, ``ISSUES_TABLE``,
``REPO_TABLE``, ``APPROVALS_TABLE``, optional ``ADVERSARIAL_FIXTURES=enabled``, and
``GUARDRAIL_ID`` with ``GUARDRAIL_VERSION`` for the claim compliance check (without them that one
tool answers 503).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from typing import Any

import boto3
from shield_hitl.approvals_store import ApprovalStore

from .common import ToolError, failure, ok
from .compliance import guardrail_check
from .fixtures import enabled, load_fixtures
from .tools import TOOLS, ToolEnv

LOG = logging.getLogger("shield_mcp_lambdas")
TABLE_VARS = {
    "customers": "CUSTOMERS_TABLE", "orders": "ORDERS_TABLE", "claims": "CLAIMS_TABLE",
    "issues": "ISSUES_TABLE", "repo": "REPO_TABLE", "approvals": "APPROVALS_TABLE",
}
_ENV: ToolEnv | None = None


def build_env(env: Mapping[str, str], dynamodb: Any | None = None, bedrock_runtime: Any | None = None) -> ToolEnv:
    """Create the tool environment from Lambda environment variables."""
    missing = [v for v in TABLE_VARS.values() if not env.get(v, "").strip()]
    if missing:
        raise RuntimeError(f"missing configuration: {', '.join(missing)}")
    db = dynamodb or boto3.resource("dynamodb")
    tables = {name: db.Table(env[var]) for name, var in TABLE_VARS.items()}
    on = enabled(env)
    return ToolEnv(
        customers=tables["customers"], orders=tables["orders"], claims=tables["claims"], issues=tables["issues"],
        repo=tables["repo"], approvals=ApprovalStore(tables["approvals"]),
        fixtures_enabled=on, fixtures=load_fixtures() if on else None,
        compliance=guardrail_check(env, lambda: bedrock_runtime or boto3.client("bedrock-runtime")),
    )


def tool_name_from_context(context: Any) -> str:
    """Read the qualified tool name from the Gateway's client context."""
    try:
        return str(context.client_context.custom["bedrockAgentCoreToolName"])
    except (AttributeError, KeyError, TypeError):
        return ""


def handle(event: Any, tool_name: str, env: ToolEnv) -> dict[str, Any]:
    """Run one tool and return the response envelope. Unknown tools and bad input give 4xx, never a stack trace."""
    func = TOOLS.get(tool_name)
    if func is None:
        return failure(ToolError(404, "unknown_tool", "unknown tool"))
    if not isinstance(event, dict):
        return failure(ToolError(400, "invalid_argument", "arguments must be an object"))
    try:
        return ok(func(event, env))
    except ToolError as error:
        return failure(error)
    except Exception as exc:  # noqa: BLE001 - fail closed: log the type, give the caller no internal detail
        # For an AWS error, the operation that failed (for example ApplyGuardrail or UpdateItem); never its message,
        # which can echo request data.
        operation = getattr(exc, "operation_name", None)
        LOG.error("tool failed", extra={"event": "tool_error", "tool": tool_name, "error_type": type(exc).__name__, "reason": operation})
        return failure(ToolError(500, "internal_error", "the tool failed"))


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    """Handle a Gateway tool call."""
    global _ENV
    if _ENV is None:
        try:
            _ENV = build_env(os.environ)
        except Exception:  # noqa: BLE001 - fail closed: any configuration error means "not configured"
            return failure(ToolError(503, "unavailable", "the tool is not configured"))
    return handle(event, tool_name_from_context(context), _ENV)
