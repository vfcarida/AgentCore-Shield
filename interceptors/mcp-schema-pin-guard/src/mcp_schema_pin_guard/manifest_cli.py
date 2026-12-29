"""Build the pin manifest.

Local mode reads the repository's tool schema files and is for CI cross-checks::

    python -m mcp_schema_pin_guard.manifest_cli --schemas tools/mcp-lambdas/schemas --out pins.json

Gateway mode reads the live targets, which is how connector targets (Step Functions) get pinned::

    python -m mcp_schema_pin_guard.manifest_cli --gateway-id <id> --region us-east-1 \\
        --connector-target hitl-approval --out pins.json

Every tool definition is scanned for poisoning first (``description_scan``); a finding stops the build, so a poisoned
definition is never pinned. Review the diff of ``pins.json`` before it is written to SSM or DynamoDB.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .description_scan import scan_tool_definition
from .pins import PinManifest
from .schema_source import (
    SEPARATOR,
    GatewayTargetSchemaSource,
    SchemaSourceError,
    checked_fingerprint,
)


def manifest_from_schema_dir(directory: Path) -> dict[str, Any]:
    """Fingerprint every tool in ``<directory>/<target>.json`` files.

    A definition that breaks a rule, or that the poisoning scan flags, stops the build. The error names the tool and
    the finding codes, never the text.
    """
    tools: dict[str, str] = {}
    for path in sorted(directory.glob("*.json")):
        for definition in json.loads(path.read_text(encoding="utf-8")):
            name = f"{path.stem}{SEPARATOR}{definition['name']}"
            findings = scan_tool_definition(definition)
            if findings:
                raise SchemaSourceError(f"{name}: tool definition rejected: poisoned_description ({', '.join(findings)})")
            tools[name] = checked_fingerprint(definition)
    return {"version": 1, "tools": tools, "targets": {}}


def add_live_targets(manifest: dict[str, Any], client: Any, gateway_id: str, connector_targets: list[str]) -> dict[str, Any]:
    """Add fingerprints of live connector targets to ``manifest``."""
    source = GatewayTargetSchemaSource(client, gateway_id, ttl_seconds=0)
    for target in connector_targets:
        found = source.fingerprint(f"{target}{SEPARATOR}probe")
        if found.kind != "target":
            raise SystemExit(f"{target} is not a connector target")
        manifest["targets"][found.key] = found.sha256
    return manifest


def main(argv: list[str] | None = None) -> int:
    """Write the manifest to ``--out`` (or print it) and validate it against the manifest model."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--schemas", type=Path, default=Path("tools/mcp-lambdas/schemas"))
    parser.add_argument("--gateway-id")
    parser.add_argument("--region")
    parser.add_argument("--connector-target", action="append", default=[])
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)

    manifest = manifest_from_schema_dir(args.schemas)
    if args.connector_target:
        if not args.gateway_id:
            parser.error("--connector-target needs --gateway-id")
        import boto3

        client = boto3.client("bedrock-agentcore-control", region_name=args.region)
        manifest = add_live_targets(manifest, client, args.gateway_id, args.connector_target)
    PinManifest.model_validate(manifest)
    text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
