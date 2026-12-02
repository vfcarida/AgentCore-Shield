"""Lambda entrypoint: ``registry_publisher.handler.lambda_handler`` (EventBridge schedule or registry event).

Environment: ``REGISTRY_ID``, ``MANIFEST_BUCKET``, ``CARD_KMS_KEY_ID`` and ``MANIFEST_KID``
(the signing key), and optional ``MANIFEST_PREFIX``, ``A2A_PROTOCOL_VERSIONS`` (default
``0.3.0,1.0``), ``MIN_RECORDS``, ``MAX_DROP_FRACTION``, ``CLOUDFRONT_DISTRIBUTION_ID``,
``S3_KMS_KEY_ID``. The EventBridge event is ignored: every run reads the registry afresh.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from typing import Any

import boto3

from strands_agentcore_shield.a2a_card_jws import JWSAgentCardSigner, KmsES256Signer
from strands_agentcore_shield.errors import SecurityConfigurationError

from .adapters import AdapterRegistry
from .publisher import ManifestPublisher, PublishConfig, PublishRefused
from .registry_client import RegistryMcpClient

LOG = logging.getLogger("registry_publisher")
REQUIRED = ("REGISTRY_ID", "MANIFEST_BUCKET", "CARD_KMS_KEY_ID", "MANIFEST_KID")


def build_publisher(env: Mapping[str, str], region: str) -> ManifestPublisher:
    """Create the publisher with real AWS clients. Makes no network call."""
    missing = [k for k in REQUIRED if not env.get(k, "").strip()]
    if missing:
        raise SecurityConfigurationError(f"missing configuration: {', '.join(missing)}")
    cfg = PublishConfig(
        registry_id=env["REGISTRY_ID"],
        bucket=env["MANIFEST_BUCKET"],
        prefix=env.get("MANIFEST_PREFIX", "manifests"),
        min_records=int(env.get("MIN_RECORDS", "1")),
        max_drop_fraction=float(env.get("MAX_DROP_FRACTION", "0.5")),
        cloudfront_distribution_id=env.get("CLOUDFRONT_DISTRIBUTION_ID") or None,
        s3_kms_key_id=env.get("S3_KMS_KEY_ID") or None,
    )
    versions = [v.strip() for v in env.get("A2A_PROTOCOL_VERSIONS", "0.3.0,1.0").split(",") if v.strip()]
    signer = JWSAgentCardSigner(KmsES256Signer(boto3.client("kms", region_name=region), env["CARD_KMS_KEY_ID"], env["MANIFEST_KID"]))
    return ManifestPublisher(
        RegistryMcpClient(region, cfg.registry_id),
        boto3.client("s3", region_name=region),
        signer,
        AdapterRegistry(versions),
        cfg,
        cloudfront=boto3.client("cloudfront") if cfg.cloudfront_distribution_id else None,
    )


def lambda_handler(event: Any, context: Any) -> dict[str, Any]:
    """Run one publish cycle. A refusal is reported and leaves the live manifest untouched."""
    region = os.environ.get("AWS_REGION", "")
    publisher = build_publisher(os.environ, region)
    try:
        return publisher.run()
    except PublishRefused as exc:
        LOG.error("publish refused", extra={"event": "publish_refused", "reason": str(exc)})
        return {"published": False, "reason": str(exc)}
