"""Retrieval over Amazon S3 Vectors: ENHANCED index, float32, 1024 dimensions, cosine distance.

Embeddings come from ``amazon.titan-embed-text-v2:0`` (``TitanV2DriftScorer.embed``).

Index mode: ``CreateIndex`` has no mode field in the current API. The bucket's default mode
is set to ``ENHANCED`` first (``PutVectorBucketDefaultIndexMode``), the index is created,
and ``GetIndex`` must then report ``ENHANCED``; otherwise ``UpdateIndexMode`` is called and
the mode is checked again.

Metadata limits (S3 Vectors documentation, ENHANCED index): filterable metadata up to 40 KB
per vector, each filterable string up to 2 KB, at most 50 keys, total metadata up to 100 KB.
This module keeps the total under 40 KB, which also fits a CLASSIC index, and measures size
as compact UTF-8 JSON. The service's exact byte accounting is not published, so the margin
is deliberate. The chunk text is stored under a non-filterable key.

Tenant isolation: every query has a ``tenantId`` filter. Global content (the OWASP playbooks)
uses the tenant value ``global``, and a query reads its own tenant plus ``global``.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from .errors import ShieldError

DIMENSION = 1024
DATA_TYPE = "float32"
DISTANCE = "cosine"
INDEX_MODE = "ENHANCED"
GLOBAL_TENANT = "global"
TEXT_KEY = "text"
SOURCE_KEY = "sourceUri"
NON_FILTERABLE_KEYS = (TEXT_KEY, SOURCE_KEY)
FILTERABLE_KEYS = ("tenantId", "owaspId", "classification", "docType", "title")
CLASSIFICATIONS = frozenset({"public", "internal", "confidential"})

MAX_TOTAL_METADATA_BYTES = 40 * 1024
MAX_FILTERABLE_METADATA_BYTES = 40 * 1024
MAX_FILTERABLE_STRING_BYTES = 2 * 1024
MAX_METADATA_KEYS = 50
MAX_VECTORS_PER_PUT = 500
MAX_PUT_REQUEST_BYTES = 20 * 1024 * 1024
MAX_KEY_LENGTH = 1024

_TENANT = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_OWASP = re.compile(r"^(ASI(0[1-9]|10)|MCP(0[1-9]|10):2025)$")


class VectorPayloadError(ShieldError, ValueError):
    """A vector or its metadata breaks a size, type, or isolation rule."""


def _json_bytes(value: Any) -> int:
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


@dataclass(frozen=True)
class Chunk:
    """One piece of text to index."""

    key: str
    text: str
    tenant_id: str
    classification: str
    doc_type: str
    title: str
    owasp_id: str | None = None
    source_uri: str | None = None


def build_metadata(chunk: Chunk) -> dict[str, Any]:
    """Return the vector metadata for ``chunk``, checked against the limits.

    Raises:
        VectorPayloadError: If a value is invalid or a limit is exceeded.
    """
    if not _TENANT.fullmatch(chunk.tenant_id):
        raise VectorPayloadError("tenantId must be lowercase letters, digits, and hyphens")
    if chunk.classification not in CLASSIFICATIONS:
        raise VectorPayloadError("classification must be public, internal, or confidential")
    if chunk.owasp_id is not None and not _OWASP.fullmatch(chunk.owasp_id):
        raise VectorPayloadError("owaspId must be ASI01..ASI10 or MCP01:2025..MCP10:2025")
    if chunk.tenant_id == GLOBAL_TENANT and chunk.classification != "public":
        raise VectorPayloadError("global content must be public")
    filterable: dict[str, Any] = {
        "tenantId": chunk.tenant_id,
        "classification": chunk.classification,
        "docType": chunk.doc_type,
        "title": chunk.title,
    }
    if chunk.owasp_id:
        filterable["owaspId"] = chunk.owasp_id
    for key, value in filterable.items():
        if not isinstance(value, str) or not value or len(value.encode("utf-8")) > MAX_FILTERABLE_STRING_BYTES:
            raise VectorPayloadError(f"filterable value {key} is empty or larger than 2 KB")
    metadata = dict(filterable)
    metadata[TEXT_KEY] = chunk.text
    if chunk.source_uri:
        metadata[SOURCE_KEY] = chunk.source_uri
    check_metadata(metadata)
    return metadata


def check_metadata(metadata: Mapping[str, Any]) -> None:
    """Check key count, filterable size, string sizes, and total size. Raises ``VectorPayloadError``."""
    if len(metadata) > MAX_METADATA_KEYS:
        raise VectorPayloadError("more than 50 metadata keys")
    filterable = {k: v for k, v in metadata.items() if k not in NON_FILTERABLE_KEYS}
    for key, value in filterable.items():
        values = value if isinstance(value, list) else [value]
        for item in values:
            if isinstance(item, str) and len(item.encode("utf-8")) > MAX_FILTERABLE_STRING_BYTES:
                raise VectorPayloadError(f"filterable string {key} is larger than 2 KB")
    if _json_bytes(filterable) > MAX_FILTERABLE_METADATA_BYTES:
        raise VectorPayloadError("filterable metadata is larger than 40 KB")
    if _json_bytes(dict(metadata)) > MAX_TOTAL_METADATA_BYTES:
        raise VectorPayloadError("total metadata is larger than 40 KB")


def split_text(text: str, max_chars: int = 2000, overlap: int = 200) -> list[str]:
    """Split ``text`` on paragraph boundaries into pieces of at most ``max_chars``, with overlap.

    2,000 characters keeps a chunk well inside the 40 KB metadata budget (the text is stored
    in metadata) and within Titan V2's input limits.
    """
    if max_chars <= overlap:
        raise ValueError("max_chars must be larger than overlap")
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    current = ""
    for paragraph in paragraphs:
        while len(paragraph) > max_chars:
            head, paragraph = paragraph[:max_chars], paragraph[max_chars - overlap :]
            if current:
                chunks.append(current)
                current = ""
            chunks.append(head)
        candidate = f"{current}\n\n{paragraph}" if current else paragraph
        if len(candidate) <= max_chars:
            current = candidate
        else:
            chunks.append(current)
            current = (current[-overlap:] + "\n\n" + paragraph) if overlap else paragraph
            if len(current) > max_chars:
                current = paragraph
    if current:
        chunks.append(current)
    return chunks


def check_vector(values: Sequence[float]) -> list[float]:
    """Return the vector as floats if it has 1024 finite values and a nonzero norm (cosine needs one)."""
    if len(values) != DIMENSION:
        raise VectorPayloadError("vector must have 1024 dimensions")
    floats = [float(v) for v in values]
    if not all(math.isfinite(v) for v in floats) or not any(floats):
        raise VectorPayloadError("vector must be finite and nonzero")
    return floats


def batch_put_requests(vectors: Iterable[Mapping[str, Any]]) -> list[list[dict[str, Any]]]:
    """Group vectors into ``PutVectors`` batches: at most 500 vectors and under 20 MiB per request."""
    batches: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    size = 0
    for vector in vectors:
        item = dict(vector)
        if not 1 <= len(str(item.get("key", ""))) <= MAX_KEY_LENGTH:
            raise VectorPayloadError("vector key must be 1 to 1024 characters")
        # Measured with default separators (", " and ": "), which is larger than any compact
        # wire encoding, so a batch never exceeds the request limit whatever the serializer does.
        item_size = len(json.dumps(item, ensure_ascii=False).encode("utf-8")) + 2
        if current and (len(current) == MAX_VECTORS_PER_PUT or size + item_size > MAX_PUT_REQUEST_BYTES - 64 * 1024):
            batches.append(current)
            current, size = [], 0
        current.append(item)
        size += item_size
    if current:
        batches.append(current)
    return batches


@dataclass
class LatencyRecorder:
    """Keeps query latencies and reports percentiles (nearest-rank)."""

    samples_ms: list[float] = field(default_factory=list)

    def add(self, milliseconds: float) -> None:
        """Record one latency."""
        self.samples_ms.append(milliseconds)

    def percentile(self, p: float) -> float:
        """Return the nearest-rank percentile. Raises ``ValueError`` with no samples."""
        if not self.samples_ms:
            raise ValueError("no samples")
        ordered = sorted(self.samples_ms)
        rank = max(1, math.ceil(p / 100 * len(ordered)))
        return ordered[rank - 1]

    def summary(self, band_ms: tuple[float, float] = (100.0, 300.0)) -> dict[str, Any]:
        """Return count, p50, p95, and whether both fall inside ``band_ms`` (the expected RAG band)."""
        p50, p95 = self.percentile(50), self.percentile(95)
        return {
            "count": len(self.samples_ms),
            "p50Ms": round(p50, 1),
            "p95Ms": round(p95, 1),
            "bandMs": list(band_ms),
            "withinBand": band_ms[0] <= p50 and p95 <= band_ms[1],
        }


def tenant_filter(tenant_id: str, extra: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return a filter for the tenant's own vectors plus global ones, combined with ``extra``."""
    if not _TENANT.fullmatch(tenant_id) or tenant_id == GLOBAL_TENANT:
        raise VectorPayloadError("query tenant must be a real tenant id")
    scope = {"tenantId": {"$in": [tenant_id, GLOBAL_TENANT]}}
    if not extra:
        return scope
    for key in extra:
        if key == "tenantId" or key.startswith("$"):
            raise VectorPayloadError("extra filters may not touch tenantId or use top-level operators")
    return {"$and": [scope, {k: v for k, v in extra.items()}]}


@dataclass(frozen=True)
class SearchHit:
    """One query result."""

    key: str
    distance: float | None
    text: str
    metadata: Mapping[str, Any]


class S3VectorsRag:
    """Index and query one S3 Vectors index."""

    def __init__(
        self,
        s3vectors: Any,
        bucket: str,
        index: str,
        embed: Callable[[str], Sequence[float]],
        clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        """Create the client. ``embed`` returns a 1024-dimension Titan V2 embedding."""
        self._s3v, self._bucket, self._index, self._embed, self._clock = s3vectors, bucket, index, embed, clock
        self.latency = LatencyRecorder()

    def ensure_index(self) -> dict[str, Any]:
        """Create the bucket's index with the fixed shape and make sure it is ENHANCED. Idempotent.

        Raises:
            ShieldError: If an existing index has a different shape, or the mode cannot be set.
        """
        self._s3v.put_vector_bucket_default_index_mode(vectorBucketName=self._bucket, defaultIndexMode=INDEX_MODE)
        try:
            self._s3v.create_index(
                vectorBucketName=self._bucket,
                indexName=self._index,
                dataType=DATA_TYPE,
                dimension=DIMENSION,
                distanceMetric=DISTANCE,
                metadataConfiguration={"nonFilterableMetadataKeys": list(NON_FILTERABLE_KEYS)},
            )
        except Exception as exc:  # an existing index is fine if its shape matches (checked below)
            if getattr(exc, "response", {}).get("Error", {}).get("Code") != "ConflictException":
                raise
        index = self._s3v.get_index(vectorBucketName=self._bucket, indexName=self._index)["index"]
        if (index["dataType"], index["dimension"], index["distanceMetric"]) != (DATA_TYPE, DIMENSION, DISTANCE):
            raise ShieldError("existing index has a different data type, dimension, or distance metric")
        if index.get("indexMode") != INDEX_MODE:
            self._s3v.update_index_mode(vectorBucketName=self._bucket, indexName=self._index, indexMode=INDEX_MODE)
            index = self._s3v.get_index(vectorBucketName=self._bucket, indexName=self._index)["index"]
            if index.get("indexMode") != INDEX_MODE:
                raise ShieldError("index mode is not ENHANCED")
        return index  # type: ignore[no-any-return]

    def index_chunks(self, chunks: Iterable[Chunk]) -> int:
        """Embed and write ``chunks``. Returns the number of vectors written."""
        vectors = [
            {"key": c.key, "data": {"float32": check_vector(self._embed(c.text))}, "metadata": build_metadata(c)}
            for c in chunks
        ]
        for batch in batch_put_requests(vectors):
            self._s3v.put_vectors(vectorBucketName=self._bucket, indexName=self._index, vectors=batch)
        return len(vectors)

    def query(self, tenant_id: str, text: str, top_k: int = 5, filters: Mapping[str, Any] | None = None) -> list[SearchHit]:
        """Search the tenant's and global vectors. Records the query latency (embedding excluded)."""
        vector = check_vector(self._embed(text))
        query_filter = tenant_filter(tenant_id, filters)
        start = self._clock()
        response = self._s3v.query_vectors(
            vectorBucketName=self._bucket,
            indexName=self._index,
            topK=max(1, min(int(top_k), 100)),
            queryVector={"float32": vector},
            filter=query_filter,
            queryMode=INDEX_MODE,
            returnMetadata=True,
            returnDistance=True,
        )
        self.latency.add((self._clock() - start) * 1000)
        hits = []
        for item in response.get("vectors", []):
            metadata = item.get("metadata") or {}
            if metadata.get("tenantId") not in (tenant_id, GLOBAL_TENANT):
                continue  # defense in depth: never return another tenant's text
            hits.append(SearchHit(item["key"], item.get("distance"), str(metadata.get(TEXT_KEY, "")), metadata))
        return hits
