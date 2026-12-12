#!/usr/bin/env python3
"""Turn on CloudWatch Transaction Search once per account and Region, keeping span indexing at 1%.

Steps (AgentCore Observability "Enable transaction search using an API"):

1. A CloudWatch Logs resource policy that lets X-Ray write to ``aws/spans`` and
   ``/aws/application-signals/data``, limited to this account (``aws:SourceAccount``) and this
   account's X-Ray ARNs (``aws:SourceArn``).
2. ``UpdateTraceSegmentDestination`` to ``CloudWatchLogs``.
3. The ``Default`` indexing rule at a desired sampling percentage of exactly 1. Indexing 1% of
   spans is free; a higher value costs money, so this script never sets one.

Every step reads first and changes nothing that is already right, so running it twice is
safe. Without ``--apply`` it only prints the plan.

Usage::

    enable_transaction_search.py --region us-east-1            # plan
    enable_transaction_search.py --region us-east-1 --apply    # change
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

POLICY_NAME = "TransactionSearchXRayAccess"
FREE_INDEXING_PERCENT = 1.0
DEFAULT_RULE = "Default"


def resource_policy(account: str, region: str, partition: str = "aws") -> dict[str, Any]:
    """Return the logs resource policy that lets X-Ray deliver spans for this account only."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TransactionSearchXRayAccess",
                "Effect": "Allow",
                "Principal": {"Service": "xray.amazonaws.com"},
                "Action": "logs:PutLogEvents",
                "Resource": [
                    f"arn:{partition}:logs:{region}:{account}:log-group:aws/spans:*",
                    f"arn:{partition}:logs:{region}:{account}:log-group:/aws/application-signals/data:*",
                ],
                "Condition": {
                    "ArnLike": {"aws:SourceArn": f"arn:{partition}:xray:{region}:{account}:*"},
                    "StringEquals": {"aws:SourceAccount": account},
                },
            }
        ],
    }


def _policy_present(logs: Any, wanted: dict[str, Any]) -> bool:
    token = None
    while True:
        page = logs.describe_resource_policies(**({"nextToken": token} if token else {}))
        for policy in page.get("resourcePolicies", []):
            if policy.get("policyName") == POLICY_NAME and json.loads(policy.get("policyDocument", "{}")) == wanted:
                return True
        token = page.get("nextToken")
        if not token:
            return False


def _default_rule_percent(xray: Any) -> float | None:
    token = None
    while True:
        page = xray.get_indexing_rules(**({"NextToken": token} if token else {}))
        for rule in page.get("IndexingRules", []):
            if rule.get("Name") == DEFAULT_RULE:
                return (rule.get("Rule", {}).get("Probabilistic") or {}).get("DesiredSamplingPercentage")
        token = page.get("NextToken")
        if not token:
            return None


def plan_and_apply(logs: Any, xray: Any, account: str, region: str, apply: bool) -> list[dict[str, Any]]:
    """Return the steps with their state. With ``apply`` the needed changes are made."""
    steps: list[dict[str, Any]] = []
    policy = resource_policy(account, region)
    if _policy_present(logs, policy):
        steps.append({"step": "logs resource policy", "state": "already set"})
    else:
        if apply:
            logs.put_resource_policy(policyName=POLICY_NAME, policyDocument=json.dumps(policy, separators=(",", ":")))
        steps.append({"step": "logs resource policy", "state": "set" if apply else "would set"})

    destination = xray.get_trace_segment_destination()
    if destination.get("Destination") == "CloudWatchLogs":
        steps.append({"step": "trace segment destination", "state": f"already CloudWatchLogs ({destination.get('Status')})"})
    else:
        if apply:
            xray.update_trace_segment_destination(Destination="CloudWatchLogs")
        steps.append({"step": "trace segment destination", "state": "set to CloudWatchLogs" if apply else "would set to CloudWatchLogs"})

    current = _default_rule_percent(xray)
    if current == FREE_INDEXING_PERCENT:
        steps.append({"step": "indexing rule", "state": "already 1% (free)"})
    else:
        if apply:
            xray.update_indexing_rule(Name=DEFAULT_RULE, Rule={"Probabilistic": {"DesiredSamplingPercentage": FREE_INDEXING_PERCENT}})
        steps.append({"step": "indexing rule", "state": f"{'set' if apply else 'would set'} from {current} to 1% (free)"})
    return steps


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--apply", action="store_true", help="make the changes (default: print the plan)")
    args = parser.parse_args(argv)
    import boto3

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    account = session.client("sts", region_name=args.region).get_caller_identity()["Account"]
    steps = plan_and_apply(session.client("logs", region_name=args.region), session.client("xray", region_name=args.region), account, args.region, args.apply)
    print(json.dumps({"account": account, "region": args.region, "applied": args.apply, "steps": steps}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
