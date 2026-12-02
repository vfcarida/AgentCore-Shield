"""Shared helpers for the synthetic tools: errors, amounts, identifiers, and the response envelope.

Responses use the envelope that AWS samples use for Gateway Lambda targets:
``{"statusCode": <int>, "body": "<json string>"}``. Verify this against a live Gateway.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from typing import Any

HITL_THRESHOLD_USD = Decimal("250")
MAX_AMOUNT_USD = Decimal("1000000")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class ToolError(Exception):
    """A business failure that the caller should see. ``code`` is stable, ``message`` is safe to show."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def ok(result: Mapping[str, Any]) -> dict[str, Any]:
    """Wrap a success result in the Lambda response envelope."""
    return {"statusCode": 200, "body": json.dumps(result, separators=(",", ":"), default=_json_default)}


def failure(error: ToolError) -> dict[str, Any]:
    """Wrap a ``ToolError`` in the Lambda response envelope."""
    return {"statusCode": error.status, "body": json.dumps({"error": error.code, "message": error.message}, separators=(",", ":"))}


def _json_default(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    raise TypeError(f"not serializable: {type(value).__name__}")


def identifier(args: Mapping[str, Any], name: str) -> str:
    """Return a required identifier argument, or raise a 400 ``ToolError``."""
    value = args.get(name)
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ToolError(400, "invalid_argument", f"{name} is missing or invalid")
    return value


def tenant(args: Mapping[str, Any]) -> str:
    """Return the tenant that the Gateway interceptor set. Without it the call is refused."""
    value = args.get("tenantId")
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ToolError(403, "tenant_required", "the call carries no tenant identity")
    return value


def amount(args: Mapping[str, Any], name: str = "amountUsd") -> Decimal:
    """Return a positive amount with at most two decimals, or raise a 400 ``ToolError``."""
    value = args.get(name)
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ToolError(400, "invalid_argument", f"{name} must be a number")
    try:
        result = Decimal(str(value))
    except InvalidOperation:
        raise ToolError(400, "invalid_argument", f"{name} must be a number") from None
    if not result.is_finite() or result <= 0 or result > MAX_AMOUNT_USD or result.as_tuple().exponent < -2:
        raise ToolError(400, "invalid_argument", f"{name} must be positive with at most two decimals")
    return result
