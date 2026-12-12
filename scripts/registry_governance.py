#!/usr/bin/env python3
"""AWS Agent Registry governance with four separate IAM personas and manual approval.

Personas and what each may do:

* ``Admin``      create and configure registries; never publishes or approves records.
* ``Publisher``  create records (DRAFT) and submit them for approval; cannot approve.
* ``Curator``    approve, reject, or deprecate submitted records; cannot create records.
* ``Consumer``   discover approved records through the discovery plane only.

Each persona runs with its own credentials (``--profile``). ``policy`` prints a
least-privilege IAM policy for a persona. Registries are created with an empty
``autoApprovalRules`` list, which the service treats as "every submission needs manual
review"; the script refuses to work with a registry that has auto-approval rules.

IAM action names use the ``agent-registry`` prefix (the signing name in the botocore model).
Check them against the Service Authorization Reference before you attach the policies.

Usage::

    registry_governance.py policy --persona Publisher --account 123456789012 --region us-east-1
    registry_governance.py --profile shield-admin create-registry --name shield-prod
    registry_governance.py --profile shield-publisher publish --registry-id <id> --type MCP --name io.example/ledger --descriptor mcp.json
    registry_governance.py --profile shield-curator review --registry-id <id> --record-id <id> --decision APPROVED --reason "security review passed"
    registry_governance.py --profile shield-consumer discover --registry-id <id> --query ledger
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import sys
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

MIN_BOTO3 = (1, 42, 87)
PERSONAS = ("Admin", "Publisher", "Curator", "Consumer")
RECORD_TYPES = ("MCP", "AGENT", "SKILL")
DESCRIPTOR_FIELD = {"MCP": "mcpServer", "AGENT": "a2aAgentCard", "SKILL": "agentSkillsDefinition"}
CURATOR_DECISIONS = ("APPROVED", "REJECTED", "DEPRECATED")
MAX_DESCRIPTOR_BYTES = 102_400

_ACTIONS: Mapping[str, Sequence[str]] = {
    "Admin": (
        "agent-registry:CreateRegistry", "agent-registry:UpdateRegistry", "agent-registry:GetRegistry",
        "agent-registry:ListRegistries", "agent-registry:DeleteRegistry", "agent-registry:TagResource",
        "agent-registry:ListTagsForResource", "agent-registry:CreatePublisher", "agent-registry:GetPublisher",
        "agent-registry:ListPublishers", "agent-registry:AssociatePublisher", "agent-registry:DisassociatePublisher",
    ),
    "Publisher": (
        "agent-registry:CreateRegistryRecord", "agent-registry:UpdateRegistryRecord", "agent-registry:GetRegistryRecord",
        "agent-registry:ListRegistryRecords", "agent-registry:SubmitRegistryRecordForApproval",
    ),
    "Curator": (
        "agent-registry:GetRegistryRecord", "agent-registry:ListRegistryRecords", "agent-registry:UpdateRegistryRecordStatus",
        "agent-registry:GetRegistry",
    ),
    "Consumer": (
        "agent-registry:SearchDiscoverableRegistryRecords", "agent-registry:ListDiscoverableRegistryRecords",
        "agent-registry:BatchGetDiscoverableRegistryRecord",
    ),
}
# Actions each persona must never hold, stated as an explicit Deny so a broader grant elsewhere
# cannot merge roles (for example, a Publisher approving its own record).
_DENIED: Mapping[str, Sequence[str]] = {
    "Admin": ("agent-registry:UpdateRegistryRecordStatus", "agent-registry:CreateRegistryRecord", "agent-registry:SubmitRegistryRecordForApproval"),
    "Publisher": ("agent-registry:UpdateRegistryRecordStatus", "agent-registry:UpdateRegistry", "agent-registry:CreateRegistry", "agent-registry:DeleteRegistry"),
    "Curator": ("agent-registry:CreateRegistryRecord", "agent-registry:UpdateRegistryRecord", "agent-registry:SubmitRegistryRecordForApproval", "agent-registry:UpdateRegistry"),
    "Consumer": ("agent-registry:CreateRegistryRecord", "agent-registry:UpdateRegistryRecord", "agent-registry:UpdateRegistryRecordStatus", "agent-registry:SubmitRegistryRecordForApproval", "agent-registry:UpdateRegistry", "agent-registry:CreateRegistry", "agent-registry:DeleteRegistry"),
}


class GovernanceError(RuntimeError):
    """A governance rule was broken or a precondition failed."""


def check_boto3_version(version: str | None = None) -> str:
    """Return the boto3 version if it is at least 1.42.87, else raise ``GovernanceError``."""
    found = version or importlib.metadata.version("boto3")
    parts = tuple(int(p) for p in found.split(".")[:3] if p.isdigit())
    if parts < MIN_BOTO3:
        raise GovernanceError(f"boto3 {found} is too old; need >= 1.42.87 for AWS Agent Registry")
    return found


def persona_policy(persona: str, account: str, region: str, registry_id: str = "*") -> dict[str, Any]:
    """Return the IAM policy document for ``persona``, scoped to one account, region, and registry."""
    if persona not in PERSONAS:
        raise GovernanceError(f"unknown persona {persona!r}")
    if not account.isdigit() or len(account) != 12:
        raise GovernanceError("account must be a 12-digit AWS account ID")
    registry = f"arn:aws:agent-registry:{region}:{account}:registry/{registry_id}"
    resources = [registry, f"{registry}/record/*"]
    if persona == "Admin":
        resources.append(f"arn:aws:agent-registry:{region}:{account}:*")  # CreateRegistry has no registry ARN yet
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": f"{persona}Allow", "Effect": "Allow", "Action": list(_ACTIONS[persona]), "Resource": resources},
            {"Sid": f"{persona}DenyOtherDuties", "Effect": "Deny", "Action": list(_DENIED[persona]), "Resource": "*"},
        ],
    }


def _client(session: Any, name: str, region: str) -> Any:
    return session.client(name, region_name=region)


def create_registry(control: Any, name: str, description: str, kms_key_arn: str | None = None) -> str:
    """Create a registry whose submissions all need manual approval. Returns the registry ARN."""
    kwargs: dict[str, Any] = {
        "name": name,
        "description": description,
        "approvalConfiguration": {"autoApprovalRules": []},
        "clientToken": f"shield-{uuid.uuid4().hex}",
    }
    if kms_key_arn:
        kwargs["encryptionConfiguration"] = {"kmsKeyArn": kms_key_arn}
    return str(control.create_registry(**kwargs)["registryArn"])


def require_manual_approval(control: Any, registry_id: str) -> None:
    """Raise ``GovernanceError`` if the registry approves any submission automatically."""
    registry = control.get_registry(registryId=registry_id)
    rules = (registry.get("approvalConfiguration") or {}).get("autoApprovalRules") or []
    if rules:
        raise GovernanceError("registry has auto-approval rules; manual approval is mandatory")


def publish(control: Any, registry_id: str, record_type: str, name: str, descriptor: str, description: str, version: str) -> dict[str, Any]:
    """Create a DRAFT record and submit it for review. The record is not discoverable until a Curator approves it."""
    if record_type not in RECORD_TYPES:
        raise GovernanceError(f"record type must be one of {RECORD_TYPES}")
    if not descriptor or len(descriptor.encode("utf-8")) > MAX_DESCRIPTOR_BYTES:
        raise GovernanceError("descriptor is empty or larger than 100 KB")
    json.loads(descriptor)  # must be JSON
    require_manual_approval(control, registry_id)
    created = control.create_registry_record(
        registryId=registry_id,
        name=name,
        description=description,
        recordType=record_type,
        recordVersion=version,
        descriptors={DESCRIPTOR_FIELD[record_type]: {"data": descriptor}},
        clientToken=f"shield-{uuid.uuid4().hex}",
    )
    record_id = created["recordArn"].rsplit("/", 1)[-1]
    submitted = control.submit_registry_record_for_approval(registryId=registry_id, recordId=record_id)
    if submitted["status"] == "APPROVED":
        raise GovernanceError("record was approved without review; check the registry configuration")
    return {"recordId": record_id, "status": submitted["status"]}


def review(control: Any, registry_id: str, record_id: str, decision: str, reason: str) -> dict[str, Any]:
    """Record a Curator decision on a submitted record. A reason is required."""
    if decision not in CURATOR_DECISIONS:
        raise GovernanceError(f"decision must be one of {CURATOR_DECISIONS}")
    if not reason.strip():
        raise GovernanceError("a review reason is required")
    record = control.get_registry_record(registryId=registry_id, recordId=record_id)
    allowed_from = {"APPROVED": "PENDING_APPROVAL", "REJECTED": "PENDING_APPROVAL", "DEPRECATED": "APPROVED"}[decision]
    if record["status"] != allowed_from:
        raise GovernanceError(f"a {decision} decision needs status {allowed_from}, record is {record['status']}")
    result = control.update_registry_record_status(registryId=registry_id, recordId=record_id, status=decision, statusReason=reason[:255])
    return {"recordId": record_id, "status": result["status"]}


def discover(data_plane: Any, registry_id: str, query: str, max_results: int = 10) -> list[dict[str, Any]]:
    """Search approved records through the discovery plane."""
    response = data_plane.search_discoverable_registry_records(registryIds=[registry_id], searchQuery=query, maxResults=max(1, min(max_results, 20)))
    return [
        {"recordId": r.get("recordId"), "name": r.get("name"), "recordType": r.get("recordType"), "status": r.get("status")}
        for r in response.get("registryRecords", [])
    ]


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", help="AWS profile of the persona that runs the command")
    parser.add_argument("--region", default="us-east-1")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("policy")
    p.add_argument("--persona", choices=PERSONAS, required=True)
    p.add_argument("--account", required=True)
    p.add_argument("--registry-id", default="*")
    c = sub.add_parser("create-registry")
    c.add_argument("--name", required=True)
    c.add_argument("--description", default="AgentCore Shield registry (manual approval)")
    c.add_argument("--kms-key-arn")
    pub = sub.add_parser("publish")
    pub.add_argument("--registry-id", required=True)
    pub.add_argument("--type", choices=RECORD_TYPES, required=True)
    pub.add_argument("--name", required=True)
    pub.add_argument("--descriptor", type=Path, required=True)
    pub.add_argument("--description", default="Published by AgentCore Shield")
    pub.add_argument("--version", default="1")
    r = sub.add_parser("review")
    r.add_argument("--registry-id", required=True)
    r.add_argument("--record-id", required=True)
    r.add_argument("--decision", choices=CURATOR_DECISIONS, required=True)
    r.add_argument("--reason", required=True)
    d = sub.add_parser("discover")
    d.add_argument("--registry-id", required=True)
    d.add_argument("--query", required=True)
    args = parser.parse_args(argv)

    try:
        if args.command == "policy":
            print(json.dumps(persona_policy(args.persona, args.account, args.region, args.registry_id), indent=2))
            return 0
        check_boto3_version()
        import boto3

        session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
        if args.command == "discover":
            out: Any = discover(_client(session, "agent-registry", args.region), args.registry_id, args.query)
        else:
            control = _client(session, "agent-registry-control", args.region)
            if args.command == "create-registry":
                out = {"registryArn": create_registry(control, args.name, args.description, args.kms_key_arn)}
            elif args.command == "publish":
                out = publish(control, args.registry_id, args.type, args.name, args.descriptor.read_text(encoding="utf-8"), args.description, args.version)
            else:
                out = review(control, args.registry_id, args.record_id, args.decision, args.reason)
        print(json.dumps(out, indent=2, default=str))
        return 0
    except GovernanceError as exc:
        print(f"registry_governance: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
