data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  region    = data.aws_region.current.region
}

# One customer managed key for AgentCore data at rest: Memory, Gateway, policy engine, the
# Identity token vault, Guardrails, S3 Vectors, and the vended log groups.
data "aws_iam_policy_document" "data_key" {
  # Standard KMS root statement: lets IAM policies in this account grant use of the key, and
  # prevents the key from becoming unmanageable. See docs/adr/0001-wildcard-resources.md.
  statement {
    sid       = "AccountRootAdministers"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account}:root"]
    }
  }

  # S3 Vectors maintains the index in the background with its own service principal.
  statement {
    sid       = "S3VectorsIndexing"
    actions   = ["kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["indexing.s3vectors.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:s3vectors:${local.region}:${local.account}:bucket/*"]
    }
    condition {
      test     = "ForAnyValue:StringEquals"
      variable = "kms:EncryptionContextKeys"
      values   = ["aws:s3vectors:arn", "aws:s3vectors:resource-id"]
    }
  }

  # CloudWatch Logs encrypts the vended and runtime log groups of this account and Region.
  statement {
    sid       = "CloudWatchLogsGroups"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account}:log-group:*"]
    }
  }
  # The alerts topic (alerts.tf) is encrypted with this key. SNS needs it to store messages, and CloudWatch
  # alarms need it to publish to an encrypted topic.
  statement {
    sid       = "AlertsTopicEncryption"
    actions   = ["kms:GenerateDataKey*", "kms:Decrypt"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com", "cloudwatch.amazonaws.com", "events.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
  }
}

resource "aws_kms_key" "data" {
  description             = "${var.name_prefix} AgentCore data at rest"
  key_usage               = "ENCRYPT_DECRYPT"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = var.kms_deletion_window_days
  policy                  = data.aws_iam_policy_document.data_key.json
  tags                    = var.tags
}

resource "aws_kms_alias" "data" {
  name          = "alias/${var.name_prefix}-data"
  target_key_id = aws_kms_key.data.key_id
}

# ES256 key for A2A Agent Card JWS signatures and the signed registry manifest (spec 01).
resource "aws_kms_key" "card_signing" {
  description              = "${var.name_prefix} A2A Agent Card and manifest signing (ES256)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  deletion_window_in_days  = var.kms_deletion_window_days
  tags                     = var.tags
}

resource "aws_kms_alias" "card_signing" {
  name          = "alias/${var.name_prefix}-card-signing"
  target_key_id = aws_kms_key.card_signing.key_id
}
