#!/usr/bin/env python3
"""Seed the S3 Vectors index with OWASP playbooks and synthetic compliance runbooks, then measure query latency.

The index is ENHANCED, float32, 1024 dimensions, cosine distance. Embeddings come from
``amazon.titan-embed-text-v2:0``. Metadata carries ``tenantId``, ``owaspId``,
``classification``, ``docType``, and ``title`` (filterable) and the chunk text (not
filterable), kept under 40 KB per vector.

After seeding, the script runs ``--probe-queries`` tenant-scoped queries and prints p50 and
p95 query latency (S3 Vectors call only, embedding excluded), with the expected 100 to 300 ms
band for agentic RAG. Latency depends on the Region and the client's network position, so run
it from the same Region as the agents.

Usage::

    seed_s3_vectors.py --bucket shield-rag --index playbooks --region us-east-1 [--dry-run]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rag_corpus import Document, all_documents  # noqa: E402

from strands_agentcore_shield.s3_vectors_rag import Chunk, S3VectorsRag, build_metadata, split_text  # noqa: E402

PROBES = (
    ("tenant-a", "how do I approve a large refund"),
    ("tenant-a", "memory poisoning response"),
    ("tenant-b", "how long is conversation memory kept"),
    ("tenant-b", "tool definition changed after approval"),
)


def chunks_for(documents: list[Document], max_chars: int = 2000) -> list[Chunk]:
    """Split documents into chunks with stable keys ``<doc id>#<n>``."""
    chunks = []
    for doc in documents:
        for i, text in enumerate(split_text(doc.text, max_chars=max_chars)):
            chunks.append(Chunk(
                key=f"{doc.doc_id}#{i:03d}", text=text, tenant_id=doc.tenant_id, classification=doc.classification,
                doc_type=doc.doc_type, title=doc.title, owasp_id=doc.owasp_id, source_uri=f"corpus://{doc.doc_id}",
            ))
    return chunks


def seed(rag: S3VectorsRag, chunks: list[Chunk], probe_rounds: int) -> dict[str, Any]:
    """Create the index, write the chunks, and run probe queries. Returns a JSON-ready report."""
    index = rag.ensure_index()
    written = rag.index_chunks(chunks)
    for _ in range(probe_rounds):
        for tenant, question in PROBES:
            rag.query(tenant, question, top_k=3)
    return {
        "index": {k: index[k] for k in ("indexName", "dimension", "distanceMetric", "dataType", "indexMode") if k in index},
        "vectorsWritten": written,
        "latency": rag.latency.summary() if rag.latency.samples_ms else None,
    }


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bucket", required=True)
    parser.add_argument("--index", required=True)
    parser.add_argument("--region", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--probe-rounds", type=int, default=5)
    parser.add_argument("--dry-run", action="store_true", help="validate chunks and metadata sizes only")
    args = parser.parse_args(argv)

    chunks = chunks_for(all_documents())
    sizes = [len(json.dumps(build_metadata(c), separators=(",", ":")).encode()) for c in chunks]
    if args.dry_run:
        print(json.dumps({"chunks": len(chunks), "maxMetadataBytes": max(sizes), "limitBytes": 40 * 1024}))
        return 0

    import boto3

    from strands_agentcore_shield.titan_drift import TitanV2DriftScorer

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    embedder = TitanV2DriftScorer(session.client("bedrock-runtime", region_name=args.region))
    rag = S3VectorsRag(session.client("s3vectors", region_name=args.region), args.bucket, args.index, embedder.embed)
    print(json.dumps(seed(rag, chunks, args.probe_rounds), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
