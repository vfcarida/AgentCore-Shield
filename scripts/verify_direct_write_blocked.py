#!/usr/bin/env python3
"""Check that a direct SDK ``CreateEvent`` on the Memory resource is denied.

The Memory resource policy allows the data plane only for requests that the Gateway forwards
(``aws:SourceArn`` equals the Gateway ARN). Run this with any credentials that are not the
Gateway, for example a developer or CI role that has ``bedrock-agentcore:CreateEvent`` in its
own identity policy. The check passes only if the service answers ``AccessDeniedException``.

If the write unexpectedly succeeds, the script deletes the canary event, reports FAIL, and
exits 1. Any other error exits 3, because it proves nothing about the policy.

Usage::

    verify_direct_write_blocked.py --memory-id <id> --region us-east-1 [--profile ci]
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import ClientError

PASS, FAIL, INCONCLUSIVE = 0, 1, 3
CANARY_ACTOR = "shield-direct-write-canary"


def canary_event(memory_id: str) -> dict[str, Any]:
    """Return a harmless ``CreateEvent`` request that identifies itself as a test."""
    return {
        "memoryId": memory_id,
        "actorId": CANARY_ACTOR,
        "sessionId": f"canary-{uuid.uuid4().hex}",
        "eventTimestamp": datetime.now(UTC),
        "payload": [{"conversational": {"content": {"text": "AgentCore Shield direct-write canary. Safe to delete."}, "role": "OTHER"}}],
    }


def verify(client: Any, memory_id: str) -> tuple[int, dict[str, Any]]:
    """Try the direct write and return ``(exit code, report)``. The report has no credentials."""
    request = canary_event(memory_id)
    try:
        response = client.create_event(**request)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "AccessDeniedException":
            return PASS, {"result": "PASS", "detail": "direct CreateEvent was denied", "errorCode": code}
        return INCONCLUSIVE, {"result": "INCONCLUSIVE", "detail": "the call failed for another reason", "errorCode": code}
    event_id = (response.get("event") or {}).get("eventId")
    cleanup = "not attempted"
    if event_id:
        try:
            client.delete_event(memoryId=memory_id, actorId=CANARY_ACTOR, sessionId=request["sessionId"], eventId=event_id)
            cleanup = "deleted"
        except ClientError as exc:
            cleanup = f"failed: {exc.response.get('Error', {}).get('Code', 'unknown')}"
    return FAIL, {"result": "FAIL", "detail": "direct CreateEvent succeeded; the resource policy does not block it", "canaryCleanup": cleanup}


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--memory-id", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile")
    args = parser.parse_args(argv)
    import boto3

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    code, report = verify(session.client("bedrock-agentcore", region_name=args.region), args.memory_id)
    print(json.dumps(report))
    return code


if __name__ == "__main__":
    sys.exit(main())
