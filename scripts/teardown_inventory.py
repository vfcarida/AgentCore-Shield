#!/usr/bin/env python3
"""List what is left of a Shield stack after destroy. Read only: it deletes nothing.

    uv run python scripts/teardown_inventory.py --region us-east-1 --name-prefix shbox
    uv run python scripts/teardown_inventory.py --region us-east-1 --name-prefix shbox --environment sandbox --json

Two sources:

* the Resource Groups Tagging API, for every resource tagged ``project=agentcore-shield`` (both stacks tag all
  their resources; ``--environment`` narrows to one ``environment`` tag). A KMS key in PendingDeletion keeps its
  tags and is reported with its deletion date;
* CloudWatch Logs, for log groups whose names start with the stack prefix. Some are created by the services, not
  by the stack (the canary's ``cwsyn-`` groups, Runtime groups), and carry no tag.

Exit code 0 when nothing is left, 1 when something is (each item says why it may still be there), 2 on an error.
docs/TEARDOWN.md explains each kind of leftover.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Any

PROJECT_TAG = ("project", "agentcore-shield")

# Why a kind of resource can outlive destroy. Keys are the service part of the ARN, or "log-group".
REASONS = {
    "kms": "keys wait in PendingDeletion for the deletion window; cancel-key-deletion can still recover them",
    "s3": "a bucket that still holds objects or versions, or audit files under Object Lock",
    "cognito-idp": "a user pool with deletion protection ACTIVE",
    "dynamodb": "a table with deletion protection on",
    "log-group": "a log group created by a service, or kept by a CDK RETAIN policy",
    "ce": "the cost anomaly monitor is account-wide and may be shared",
    "budgets": "the budget",
}


@dataclass(frozen=True)
class Leftover:
    """One resource that is still there."""

    kind: str
    arn: str
    detail: str


def _service(arn: str) -> str:
    parts = arn.split(":")
    return parts[2] if len(parts) > 2 else "unknown"


def tagged_resources(tagging: Any, environment: str | None) -> list[str]:
    """ARNs of resources with the project tag (and the environment tag, when given)."""
    filters = [{"Key": PROJECT_TAG[0], "Values": [PROJECT_TAG[1]]}]
    if environment:
        filters.append({"Key": "environment", "Values": [environment]})
    arns: list[str] = []
    token = ""
    while True:
        page = tagging.get_resources(TagFilters=filters, **({"PaginationToken": token} if token else {}))
        arns.extend(item["ResourceARN"] for item in page.get("ResourceTagMappingList", []))
        token = page.get("PaginationToken", "")
        if not token:
            return arns


def prefixed_log_groups(logs: Any, prefixes: Iterable[str]) -> list[str]:
    """Names of log groups that start with one of ``prefixes``."""
    names: list[str] = []
    for prefix in prefixes:
        kwargs: dict[str, Any] = {"logGroupNamePrefix": prefix}
        while True:
            page = logs.describe_log_groups(**kwargs)
            names.extend(g["logGroupName"] for g in page.get("logGroups", []))
            if not page.get("nextToken"):
                break
            kwargs["nextToken"] = page["nextToken"]
    return sorted(set(names))


def key_detail(kms: Any, arn: str) -> str:
    """State of a KMS key, with its deletion date when it is pending deletion."""
    try:
        meta = kms.describe_key(KeyId=arn)["KeyMetadata"]
    except Exception:  # noqa: BLE001 - a key that cannot be described is reported as such, not hidden
        return "state unknown (describe_key failed)"
    state = str(meta.get("KeyState", "unknown"))
    when = meta.get("DeletionDate")
    return f"{state}, deleted on {when:%Y-%m-%d}" if state == "PendingDeletion" and hasattr(when, "strftime") else state


def log_prefixes(name_prefix: str) -> list[str]:
    """Log group prefixes that both stacks use for ``name_prefix``."""
    return [
        f"/aws/lambda/{name_prefix}-",
        f"/aws/lambda/cwsyn-{name_prefix}-",
        f"/aws/vendedlogs/bedrock-agentcore/{name_prefix}/",
        f"/aws/vendedlogs/states/{name_prefix}-",
    ]


def inventory(tagging: Any, logs: Any, kms: Any, name_prefix: str, environment: str | None) -> list[Leftover]:
    """Everything that is left, tagged resources first, then log groups."""
    found: list[Leftover] = []
    for arn in tagged_resources(tagging, environment):
        service = _service(arn)
        detail = key_detail(kms, arn) if service == "kms" else REASONS.get(service, "")
        found.append(Leftover(service, arn, detail))
    tagged_logs = {a.split(":log-group:", 1)[1].split(":")[0] for a in (x.arn for x in found) if ":log-group:" in a}
    for name in prefixed_log_groups(logs, log_prefixes(name_prefix)):
        if name not in tagged_logs:
            found.append(Leftover("log-group", name, REASONS["log-group"]))
    return found


def main(argv: list[str] | None = None) -> int:
    """Print the leftovers. Exit 0 when there are none, 1 when there are, 2 on an error."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--region", required=True)
    parser.add_argument("--name-prefix", required=True, help="name_prefix / namePrefix of the stack")
    parser.add_argument("--environment", help="only resources with this environment tag")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        import boto3

        session = boto3.session.Session(region_name=args.region)
        found = inventory(session.client("resourcegroupstaggingapi"), session.client("logs"), session.client("kms"), args.name_prefix, args.environment)
    except Exception as exc:  # noqa: BLE001 - report the error type only; credentials and ARNs stay out of the output
        print(f"inventory failed: {type(exc).__name__}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([asdict(f) for f in found], indent=2))
    elif not found:
        print("nothing left")
    else:
        for f in found:
            print(f"{f.kind:12} {f.arn}  ({f.detail})" if f.detail else f"{f.kind:12} {f.arn}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
