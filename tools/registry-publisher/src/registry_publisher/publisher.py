"""Build, sign, and publish the manifest. Fail-safe: a bad run never replaces a good manifest.

Flow: list approved summaries, fetch full records, keep records that pass every rule in
``records.py``, build the manifest, compare it with the live one, sign it with the KMS key,
and write it to S3 (CloudFront serves the bucket). Refusals leave the live manifest as it is:

* fewer than ``min_records`` entries,
* the entry count dropped by more than ``max_drop_fraction`` since the live manifest,
* the registry could not be read or answered oddly,
* signing failed.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import ClientError

from strands_agentcore_shield.a2a_card_jws import JWSAgentCardSigner
from strands_agentcore_shield.errors import ShieldError
from strands_agentcore_shield.jcs import canonicalize

from .adapters import AdapterRegistry
from .records import ManifestEntry, RecordRejected, to_entry
from .registry_client import RegistryMcpClient

LOG = logging.getLogger("registry_publisher")


class PublishRefused(ShieldError):
    """The manifest was not published, and the live manifest is unchanged."""


@dataclass(frozen=True)
class PublishConfig:
    """Where and how to publish."""

    registry_id: str
    bucket: str
    prefix: str = "manifests"
    min_records: int = 1
    max_drop_fraction: float = 0.5
    cloudfront_distribution_id: str | None = None
    s3_kms_key_id: str | None = None

    def key(self, name: str) -> str:
        """Return the S3 key ``<prefix>/<registry id>/<name>``."""
        return f"{self.prefix.strip('/')}/{self.registry_id}/{name}"


class ManifestPublisher:
    """Runs one publish cycle."""

    def __init__(
        self,
        registry: RegistryMcpClient,
        s3: Any,
        signer: JWSAgentCardSigner,
        adapters: AdapterRegistry,
        config: PublishConfig,
        cloudfront: Any | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Create the publisher with injected AWS clients."""
        self._registry, self._s3, self._signer, self._adapters = registry, s3, signer, adapters
        self._cfg, self._cloudfront, self._clock = config, cloudfront, clock

    def _live_manifest(self) -> dict[str, Any] | None:
        try:
            body = self._s3.get_object(Bucket=self._cfg.bucket, Key=self._cfg.key("latest.json"))["Body"].read()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("NoSuchKey", "404"):
                return None
            raise
        return json.loads(body)  # type: ignore[no-any-return]

    def collect(self) -> tuple[list[ManifestEntry], Counter[str]]:
        """Read the registry and return the entries that pass, with a count of rejection reasons."""
        summaries = self._registry.list_summaries()
        ids = sorted({s["recordId"] for s in summaries if isinstance(s.get("recordId"), str)})
        entries: list[ManifestEntry] = []
        rejected: Counter[str] = Counter()
        for record in self._registry.get_records(ids):
            try:
                entries.append(to_entry(record, self._adapters))
            except RecordRejected as exc:
                rejected[exc.code] += 1
        return sorted(entries, key=lambda e: e.record_id), rejected

    def run(self) -> dict[str, Any]:
        """Publish if the content changed. Returns counts only. Raises ``PublishRefused`` for a refusal."""
        entries, rejected = self.collect()
        if len(entries) < self._cfg.min_records:
            raise PublishRefused("too few publishable records")
        records = [e.as_json() for e in entries]
        content_sha = hashlib.sha256(canonicalize(records)).hexdigest()
        live = self._live_manifest()
        if live is not None:
            previous = len(live.get("records", []))
            if previous and len(records) < previous * (1 - self._cfg.max_drop_fraction):
                raise PublishRefused("record count dropped too far since the live manifest")
            if live.get("contentSha256") == content_sha:
                return {"published": False, "reason": "unchanged", "records": len(records), "rejected": dict(rejected)}

        manifest = {
            "version": 1,
            "registryId": self._cfg.registry_id,
            "generatedAt": int(self._clock()),
            "contentSha256": content_sha,
            "records": records,
        }
        try:
            signed = self._signer.sign(manifest)
        except Exception as exc:
            raise PublishRefused("signing failed") from exc
        body = json.dumps(signed, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self._put(self._cfg.key(f"{content_sha}.json"), body, "public, max-age=31536000, immutable")
        self._put(self._cfg.key("latest.json"), body, "public, max-age=60")
        self._invalidate()
        LOG.info("manifest published", extra={"event": "manifest_published", "redactions": {"records": len(records), "rejected": sum(rejected.values())}})
        return {"published": True, "records": len(records), "rejected": dict(rejected), "contentSha256": content_sha}

    def _put(self, key: str, body: bytes, cache_control: str) -> None:
        extra: dict[str, Any] = {"ServerSideEncryption": "aws:kms", "SSEKMSKeyId": self._cfg.s3_kms_key_id} if self._cfg.s3_kms_key_id else {}
        self._s3.put_object(Bucket=self._cfg.bucket, Key=key, Body=body, ContentType="application/json", CacheControl=cache_control, **extra)

    def _invalidate(self) -> None:
        if self._cloudfront is None or not self._cfg.cloudfront_distribution_id:
            return
        self._cloudfront.create_invalidation(
            DistributionId=self._cfg.cloudfront_distribution_id,
            InvalidationBatch={"Paths": {"Quantity": 1, "Items": ["/" + self._cfg.key("latest.json")]}, "CallerReference": f"manifest-{int(self._clock())}"},
        )
