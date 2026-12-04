#!/usr/bin/env python3
"""Register the two code-based evaluators with AgentCore Evaluations.

The Lambdas (``cedar_decision_evaluator.lambda_handler`` and
``pii_leak_evaluator.lambda_handler``) must be deployed first, with an execution role that
lets the AgentCore Evaluations service invoke them. Both are registered at ``SESSION`` level.

Usage::

    register_code_evaluators.py --region us-east-1 \\
        --cedar-lambda-arn arn:aws:lambda:...:function:shield-cedar-eval \\
        --pii-lambda-arn   arn:aws:lambda:...:function:shield-pii-eval
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from typing import Any

EVALUATORS = (
    ("ShieldCedarDecision", "Checks Gateway allow and deny decisions against scenario assertions.", "cedar"),
    ("ShieldPiiLeak", "Fails a session whose spans contain secrets or personal data.", "pii"),
)


def requests(cedar_arn: str, pii_arn: str, timeout_seconds: int = 60) -> list[dict[str, Any]]:
    """Return ``CreateEvaluator`` arguments for both evaluators."""
    arns = {"cedar": cedar_arn, "pii": pii_arn}
    return [
        {
            "evaluatorName": name,
            "description": description,
            "level": "SESSION",
            "evaluatorConfig": {"codeBased": {"lambdaConfig": {"lambdaArn": arns[key], "lambdaTimeoutInSeconds": timeout_seconds}}},
            "clientToken": f"shield-{uuid.uuid4().hex}",
        }
        for name, description, key in EVALUATORS
    ]


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--region", required=True)
    parser.add_argument("--cedar-lambda-arn", required=True)
    parser.add_argument("--pii-lambda-arn", required=True)
    args = parser.parse_args(argv)
    import boto3

    client = boto3.client("bedrock-agentcore-control", region_name=args.region)
    created = [{"name": r["evaluatorName"], "evaluatorId": client.create_evaluator(**r)["evaluatorId"]} for r in requests(args.cedar_lambda_arn, args.pii_lambda_arn)]
    print(json.dumps(created, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
