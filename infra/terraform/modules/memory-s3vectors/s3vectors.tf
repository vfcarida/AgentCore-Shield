# Amazon S3 Vectors for RAG: ENHANCED index, float32, 1024 dimensions, cosine distance
# (docs/PROJECT_CONTEXT.md section 1; spec 05).

resource "aws_s3vectors_vector_bucket" "this" {
  vector_bucket_name = var.vector_bucket_name
  force_destroy      = var.force_destroy

  # Encryption cannot change after creation. S3 Vectors needs the full key ARN.
  encryption_configuration = [{
    sse_type    = "aws:kms"
    kms_key_arn = var.kms_key_arn
  }]

  tags = var.tags
}

# Neither hashicorp/aws nor hashicorp/awscc exposes the S3 Vectors index mode. The bucket default
# is set to ENHANCED before the index exists, so the index is created ENHANCED. This needs the
# AWS CLI with the s3vectors commands on the machine that runs apply. scripts/seed_s3_vectors.py
# checks the mode with GetIndex and calls UpdateIndexMode if it is not ENHANCED.
resource "terraform_data" "default_index_mode" {
  count            = var.set_index_mode_with_aws_cli ? 1 : 0
  triggers_replace = [aws_s3vectors_vector_bucket.this.vector_bucket_arn, var.index_mode]

  provisioner "local-exec" {
    command = "aws s3vectors put-vector-bucket-default-index-mode --vector-bucket-name ${aws_s3vectors_vector_bucket.this.vector_bucket_name} --default-index-mode ${var.index_mode} --region ${local.region}"
  }
}

resource "aws_s3vectors_index" "this" {
  vector_bucket_name = aws_s3vectors_vector_bucket.this.vector_bucket_name
  index_name         = var.vector_index_name
  data_type          = "float32"
  dimension          = 1024
  distance_metric    = "cosine"

  # Must match NON_FILTERABLE_KEYS in strands_agentcore_shield/s3_vectors_rag.py.
  metadata_configuration {
    non_filterable_metadata_keys = var.non_filterable_metadata_keys
  }

  tags       = var.tags
  depends_on = [terraform_data.default_index_mode]
}

# Vector data is readable only by the reader and writer roles and writable only by the writer
# roles. Bucket and index management (used by Terraform) is not restricted here.
data "aws_iam_policy_document" "vectors" {
  statement {
    sid     = "DenyReadsOutsideAllowedRoles"
    effect  = "Deny"
    actions = ["s3vectors:GetVectors", "s3vectors:QueryVectors", "s3vectors:ListVectors"]
    resources = [
      aws_s3vectors_vector_bucket.this.vector_bucket_arn,
      "${aws_s3vectors_vector_bucket.this.vector_bucket_arn}/index/*",
    ]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = concat(var.vector_reader_role_arns, var.vector_writer_role_arns)
    }
  }

  statement {
    sid     = "DenyWritesOutsideWriterRoles"
    effect  = "Deny"
    actions = ["s3vectors:PutVectors", "s3vectors:DeleteVectors"]
    resources = [
      aws_s3vectors_vector_bucket.this.vector_bucket_arn,
      "${aws_s3vectors_vector_bucket.this.vector_bucket_arn}/index/*",
    ]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnNotLike"
      variable = "aws:PrincipalArn"
      values   = var.vector_writer_role_arns
    }
  }
}

resource "aws_s3vectors_vector_bucket_policy" "this" {
  vector_bucket_arn = aws_s3vectors_vector_bucket.this.vector_bucket_arn
  policy            = data.aws_iam_policy_document.vectors.json
}
