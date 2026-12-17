"""Lambda entry point: erase one person. Invoke it with ``lambda:InvokeFunction``; there is no public endpoint.

Event: ``{"tenant_id": "...", "actor_id": "...", "request_id": "..."}``. The caller is whoever IAM lets invoke the
function, and CloudTrail records every call. The event is never logged: it holds the person's identifier.

Settings (environment): ``MEMORY_ID``, ``BASELINE_TABLE``, ``RATE_TABLE``, ``AUDIT_TABLE``; optional
``APPROVALS_TABLE``, ``APPROVALS_MODE`` (``anonymize`` or ``keep``) and ``NAMESPACE_TEMPLATE``. A missing setting
fails the call: there is no default that erases less or more than asked.
"""
from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from typing import Any

import boto3

from .erasure import COMPLETED, DEFAULT_NAMESPACE_TEMPLATE, Eraser, ErasureError

LOG = logging.getLogger("shield_erasure")
_REQUIRED = ("MEMORY_ID", "BASELINE_TABLE", "RATE_TABLE", "AUDIT_TABLE")
_eraser: Eraser | None = None


def build_eraser(env: Mapping[str, str]) -> Eraser:
    """Build the eraser from settings.

    Raises:
        ErasureError: ``not_configured`` when a required setting is missing or empty.
    """
    if any(not env.get(name) for name in _REQUIRED):
        raise ErasureError("not_configured")
    db = boto3.resource("dynamodb")
    return Eraser(
        memory=boto3.client("bedrock-agentcore"),
        memory_id=env["MEMORY_ID"],
        baseline_table=db.Table(env["BASELINE_TABLE"]),
        rate_table=db.Table(env["RATE_TABLE"]),
        audit_table=db.Table(env["AUDIT_TABLE"]),
        approvals_table=db.Table(env["APPROVALS_TABLE"]) if env.get("APPROVALS_TABLE") else None,
        approvals_mode=env.get("APPROVALS_MODE", "anonymize"),
        namespace_template=env.get("NAMESPACE_TEMPLATE", DEFAULT_NAMESPACE_TEMPLATE),
    )


def _reply(status: int, body: Mapping[str, Any]) -> dict[str, Any]:
    return {"statusCode": status, "body": json.dumps(body, default=str)}


def lambda_handler(event: Any, context: Any, *, eraser: Eraser | None = None) -> dict[str, Any]:
    """Run one erasure request.

    Returns ``200`` when every step is done, ``202`` when some step failed (invoke again with the same
    ``request_id`` to continue), ``400`` for a malformed request, ``409`` when the request ID belongs to another
    person and ``500`` when the function is not configured.
    """
    global _eraser
    try:
        if not isinstance(event, dict):
            raise ErasureError("invalid_request")
        if eraser is None:
            _eraser = _eraser or build_eraser(os.environ)
            eraser = _eraser
        report = eraser.erase(str(event.get("tenant_id", "")), str(event.get("actor_id", "")), str(event.get("request_id", "")))
    except ErasureError as exc:
        status = {"invalid_request": 400, "request_id_conflict": 409}.get(exc.code, 500)
        LOG.warning('{"event":"erasure_refused","code":"%s"}', exc.code)
        return _reply(status, {"error": exc.code})
    return _reply(200 if report["status"] == COMPLETED else 202, report)
