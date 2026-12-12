import json
from datetime import UTC, datetime

import boto3
import pytest
from botocore.stub import ANY, Stubber
from strands_agentcore_shield.s3_vectors_rag import (
    DIMENSION,
    MAX_TOTAL_METADATA_BYTES,
    Chunk,
    LatencyRecorder,
    S3VectorsRag,
    VectorPayloadError,
    batch_put_requests,
    build_metadata,
    check_metadata,
    check_vector,
    split_text,
    tenant_filter,
)

NOW = datetime(2026, 12, 1, tzinfo=UTC)
VEC = [0.0] * (DIMENSION - 1) + [1.0]


def chunk(**over):
    base = {"key": "doc#000", "text": "Refunds of 250 USD need approval.", "tenant_id": "tenant-a", "classification": "internal", "doc_type": "compliance-runbook", "title": "Refund policy"}
    base.update(over)
    return Chunk(**base)


# ---- payload sizing ----------------------------------------------------------------------

def test_metadata_has_the_filterable_fields_and_the_text():
    md = build_metadata(chunk(owasp_id="ASI09", source_uri="corpus://doc"))
    assert md == {"tenantId": "tenant-a", "classification": "internal", "docType": "compliance-runbook", "title": "Refund policy", "owaspId": "ASI09", "text": "Refunds of 250 USD need approval.", "sourceUri": "corpus://doc"}


def test_total_metadata_is_capped_at_40_kb_measured_as_utf8_json():
    limit_text = "x" * (MAX_TOTAL_METADATA_BYTES - 200)
    build_metadata(chunk(text=limit_text))
    with pytest.raises(VectorPayloadError, match="40 KB"):
        build_metadata(chunk(text="x" * MAX_TOTAL_METADATA_BYTES))
    with pytest.raises(VectorPayloadError, match="40 KB"):
        build_metadata(chunk(text="\u00e9" * (MAX_TOTAL_METADATA_BYTES // 2)))  # 2 bytes each in UTF-8


def test_each_filterable_string_is_capped_at_2_kb():
    build_metadata(chunk(title="t" * 2048))
    with pytest.raises(VectorPayloadError, match="2 KB"):
        build_metadata(chunk(title="t" * 2049))


def test_key_count_and_list_values_are_checked():
    check_metadata({f"k{i}": "v" for i in range(50)})
    with pytest.raises(VectorPayloadError, match="50"):
        check_metadata({f"k{i}": "v" for i in range(51)})
    with pytest.raises(VectorPayloadError, match="2 KB"):
        check_metadata({"tags": ["ok", "x" * 2049]})


@pytest.mark.parametrize(
    "over",
    [
        {"tenant_id": "Tenant-A"}, {"tenant_id": "../x"}, {"classification": "secret"},
        {"owasp_id": "ASI11"}, {"owasp_id": "MCP03"}, {"tenant_id": "global", "classification": "internal"}, {"title": ""},
    ],
)
def test_bad_metadata_is_refused(over):
    with pytest.raises(VectorPayloadError):
        build_metadata(chunk(**over))


def test_vectors_must_be_1024_finite_and_nonzero():
    assert check_vector(VEC) == VEC
    for bad in ([1.0] * 1023, [0.0] * 1024, [float("nan")] + [1.0] * 1023, [float("inf")] * 1024):
        with pytest.raises(VectorPayloadError):
            check_vector(bad)


def test_put_batches_respect_500_vectors_and_the_request_size():
    small = [{"key": f"k{i}", "data": {"float32": [0.5]}} for i in range(1201)]
    assert [len(b) for b in batch_put_requests(small)] == [500, 500, 201]
    big = [{"key": f"k{i}", "data": {"float32": [0.123456789] * 1024}, "metadata": {"text": "x" * 39_000}} for i in range(700)]
    batches = batch_put_requests(big)
    assert all(len(json.dumps(b).encode()) < 20 * 1024 * 1024 for b in batches) and sum(map(len, batches)) == 700
    with pytest.raises(VectorPayloadError):
        batch_put_requests([{"key": "", "data": {}}])


def test_split_text_keeps_chunks_under_the_limit_with_overlap():
    text = "\n\n".join(f"Paragraph {i}. " + "word " * 120 for i in range(10))
    pieces = split_text(text, max_chars=1000, overlap=100)
    assert all(len(p) <= 1000 for p in pieces) and len(pieces) > 1
    assert split_text("short") == ["short"]
    assert all(len(p) <= 500 for p in split_text("y" * 2000, max_chars=500, overlap=50))


# ---- tenant scoping ----------------------------------------------------------------------

def test_every_query_is_scoped_to_the_tenant_and_global():
    assert tenant_filter("tenant-a") == {"tenantId": {"$in": ["tenant-a", "global"]}}
    assert tenant_filter("tenant-a", {"owaspId": {"$eq": "ASI06"}}) == {"$and": [{"tenantId": {"$in": ["tenant-a", "global"]}}, {"owaspId": {"$eq": "ASI06"}}]}
    for bad in ({"tenantId": {"$eq": "tenant-b"}}, {"$or": [{"tenantId": {"$eq": "tenant-b"}}]}):
        with pytest.raises(VectorPayloadError):
            tenant_filter("tenant-a", bad)
    for tenant in ("global", "Tenant-A", ""):
        with pytest.raises(VectorPayloadError):
            tenant_filter(tenant)


# ---- S3 Vectors calls, validated against the botocore model --------------------------------

def index_response(mode):
    return {"index": {"vectorBucketName": "shield-rag", "indexName": "playbooks", "indexArn": "arn:aws:s3vectors:us-east-1:123456789012:bucket/shield-rag/index/playbooks", "creationTime": NOW, "dataType": "float32", "dimension": 1024, "distanceMetric": "cosine", "indexMode": mode}}


def test_ensure_index_sets_enhanced_and_the_fixed_shape():
    client = boto3.client("s3vectors", region_name="us-east-1")
    rag = S3VectorsRag(client, "shield-rag", "playbooks", lambda t: VEC)
    with Stubber(client) as stub:
        stub.add_response("put_vector_bucket_default_index_mode", {}, {"vectorBucketName": "shield-rag", "defaultIndexMode": "ENHANCED"})
        stub.add_response("create_index", {"indexArn": "arn:aws:s3vectors:us-east-1:123456789012:bucket/shield-rag/index/playbooks"}, {
            "vectorBucketName": "shield-rag", "indexName": "playbooks", "dataType": "float32", "dimension": 1024, "distanceMetric": "cosine",
            "metadataConfiguration": {"nonFilterableMetadataKeys": ["text", "sourceUri"]},
        })
        stub.add_response("get_index", index_response("CLASSIC"), {"vectorBucketName": "shield-rag", "indexName": "playbooks"})
        stub.add_response("update_index_mode", {}, {"vectorBucketName": "shield-rag", "indexName": "playbooks", "indexMode": "ENHANCED"})
        stub.add_response("get_index", index_response("ENHANCED"), {"vectorBucketName": "shield-rag", "indexName": "playbooks"})
        assert rag.ensure_index()["indexMode"] == "ENHANCED"
        stub.assert_no_pending_responses()


def test_an_existing_index_with_another_shape_is_refused():
    client = boto3.client("s3vectors", region_name="us-east-1")
    rag = S3VectorsRag(client, "shield-rag", "playbooks", lambda t: VEC)
    wrong = index_response("ENHANCED")
    wrong["index"]["dimension"] = 1536
    with Stubber(client) as stub:
        stub.add_response("put_vector_bucket_default_index_mode", {}, None)
        stub.add_client_error("create_index", service_error_code="ConflictException", http_status_code=409)
        stub.add_response("get_index", wrong, None)
        with pytest.raises(Exception, match="different"):
            rag.ensure_index()


def test_index_and_query_payloads_and_latency():
    client = boto3.client("s3vectors", region_name="us-east-1")
    ticks = iter([0.0, 0.12, 1.0, 1.25])
    rag = S3VectorsRag(client, "shield-rag", "playbooks", lambda t: VEC, clock=lambda: next(ticks))
    with Stubber(client) as stub:
        stub.add_response("put_vectors", {}, {"vectorBucketName": "shield-rag", "indexName": "playbooks", "vectors": [
            {"key": "doc#000", "data": {"float32": VEC}, "metadata": build_metadata(chunk())},
        ]})
        hits = [
            {"key": "doc#000", "distance": 0.1, "metadata": {"tenantId": "tenant-a", "text": "own"}},
            {"key": "pb#000", "distance": 0.2, "metadata": {"tenantId": "global", "text": "playbook"}},
            {"key": "leak#000", "distance": 0.3, "metadata": {"tenantId": "tenant-b", "text": "other tenant"}},
        ]
        for _ in range(2):
            stub.add_response("query_vectors", {"vectors": hits, "distanceMetric": "cosine"}, {
                "vectorBucketName": "shield-rag", "indexName": "playbooks", "topK": 5, "queryVector": {"float32": VEC},
                "filter": {"tenantId": {"$in": ["tenant-a", "global"]}}, "queryMode": "ENHANCED", "returnMetadata": True, "returnDistance": True,
            })
        assert rag.index_chunks([chunk()]) == 1
        results = rag.query("tenant-a", "refund approval")
        rag.query("tenant-a", "refund approval")
    assert [h.text for h in results] == ["own", "playbook"], "another tenant's text is dropped even if returned"
    assert rag.latency.samples_ms == pytest.approx([120.0, 250.0])


def test_latency_percentiles_and_band():
    rec = LatencyRecorder()
    for ms in [110, 120, 130, 140, 150, 160, 170, 180, 190, 290]:
        rec.add(ms)
    assert rec.percentile(50) == 150 and rec.percentile(95) == 290
    assert rec.summary() == {"count": 10, "p50Ms": 150, "p95Ms": 290, "bandMs": [100.0, 300.0], "withinBand": True}
    rec.add(900)
    assert rec.summary()["withinBand"] is False
    with pytest.raises(ValueError):
        LatencyRecorder().percentile(50)


def test_any_is_importable_for_stubbing():
    assert ANY is not None
