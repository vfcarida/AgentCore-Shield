# The registry publisher (tools/registry-publisher): reads the approved records of the Agent Registry, signs the manifest
# with a KMS key and writes it to a private bucket (optionally behind CloudFront). The schedule lives in registry-obs.
#
# The function holds the Consumer persona's read actions only (personas.json), so it cannot create or approve a record.
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition
  build     = jsondecode(file("${var.package_dir}/manifest.json"))
  fn        = local.build.functions["registry-publisher"]
  consumer  = jsondecode(file("${path.module}/../registry-obs/personas.json")).personas["Consumer"].allow
  cdn       = var.cloudfront_distribution_id != null
  cdn_arn   = local.cdn ? "arn:${local.partition}:cloudfront::${local.account}:distribution/${var.cloudfront_distribution_id}" : null
}

check "package_matches_the_build" {
  assert {
    condition     = local.build.architecture == var.architecture
    error_message = "The packages were built for ${local.build.architecture} but architecture is ${var.architecture}. Run scripts/build_lambdas.py --arch ${var.architecture}."
  }
}

# ---- manifest bucket ------------------------------------------------------------------------------
resource "aws_s3_bucket" "manifests" {
  bucket = "${var.name_prefix}-registry-manifests-${local.account}-${local.region}"
  tags   = var.tags
}

resource "aws_s3_bucket_public_access_block" "manifests" {
  bucket                  = aws_s3_bucket.manifests.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "manifests" {
  bucket = aws_s3_bucket.manifests.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "manifests" {
  bucket = aws_s3_bucket.manifests.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "manifests" {
  bucket = aws_s3_bucket.manifests.id
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
  }
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.manifests.arn, "${aws_s3_bucket.manifests.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
  # CloudFront reads through an origin access control, scoped to this one distribution.
  dynamic "statement" {
    for_each = local.cdn ? [1] : []
    content {
      sid       = "AllowCloudFrontRead"
      actions   = ["s3:GetObject"]
      resources = ["${aws_s3_bucket.manifests.arn}/${var.manifest_prefix}/*"]
      principals {
        type        = "Service"
        identifiers = ["cloudfront.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceArn"
        values   = [local.cdn_arn]
      }
    }
  }
}

resource "aws_s3_bucket_policy" "manifests" {
  bucket     = aws_s3_bucket.manifests.id
  policy     = data.aws_iam_policy_document.bucket.json
  depends_on = [aws_s3_bucket_public_access_block.manifests]
}

# ---- the function -----------------------------------------------------------------------------------
data "aws_iam_policy_document" "publisher" {
  statement {
    sid       = "ReadApprovedRecords"
    actions   = local.consumer
    resources = [var.registry_arn, "${var.registry_arn}/record/*"]
  }
  statement {
    sid       = "ReadAndWriteManifests"
    actions   = ["s3:GetObject", "s3:PutObject"]
    resources = ["${aws_s3_bucket.manifests.arn}/${var.manifest_prefix}/*"]
  }
  statement {
    sid       = "SignCards"
    actions   = ["kms:Sign", "kms:GetPublicKey"]
    resources = [var.card_signing_key_arn]
  }
  statement {
    sid       = "UseBucketKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
  dynamic "statement" {
    for_each = local.cdn ? [1] : []
    content {
      sid       = "InvalidateCache"
      actions   = ["cloudfront:CreateInvalidation"]
      resources = [local.cdn_arn]
    }
  }
}

module "function" {
  source = "../lambda-function"

  name                = "${var.name_prefix}-registry-publisher"
  description         = "Publishes the signed manifest of the approved Agent Registry records."
  tags                = var.tags
  package_file        = "${var.package_dir}/${local.fn.file}"
  handler             = local.fn.handler
  kms_key_arn         = var.kms_key_arn
  architecture        = var.architecture
  timeout_seconds     = var.timeout_seconds
  memory_size_mb      = var.memory_size_mb
  log_retention_days  = var.log_retention_days
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  environment = merge(
    {
      REGISTRY_ID       = var.registry_id
      MANIFEST_BUCKET   = aws_s3_bucket.manifests.id
      MANIFEST_PREFIX   = var.manifest_prefix
      CARD_KMS_KEY_ID   = var.card_signing_key_arn
      MANIFEST_KID      = var.manifest_kid
      S3_KMS_KEY_ID     = var.kms_key_arn
      MIN_RECORDS       = tostring(var.min_records)
      MAX_DROP_FRACTION = tostring(var.max_drop_fraction)
    },
    local.cdn ? { CLOUDFRONT_DISTRIBUTION_ID = var.cloudfront_distribution_id } : {},
  )
  role_policies = { publisher = data.aws_iam_policy_document.publisher.json }
}
