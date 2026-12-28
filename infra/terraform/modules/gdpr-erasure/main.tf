# GDPR Article 17 erasure of one person (docs/GDPR_ERASURE.md). One Lambda, invoked with IAM only (there is no
# public endpoint), and the table that audits every request. Code: tools/gdpr-erasure.
#
# The function deletes Memory events and records, the memory guard's baseline and write-rate items, and replaces the
# person's identifier in approvals. It cannot touch anything else: the role names each table and the one Memory.
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account        = data.aws_caller_identity.current.account_id
  region         = data.aws_region.current.region
  partition      = data.aws_partition.current.partition
  build          = jsondecode(file("${var.package_dir}/manifest.json"))
  with_approvals = var.approvals_table_arn != null
}

check "package_matches_the_build" {
  assert {
    condition     = local.build.architecture == var.architecture
    error_message = "The packages were built for ${local.build.architecture} but architecture is ${var.architecture}. Run scripts/build_lambdas.py --arch ${var.architecture}."
  }
}

check "approvals_table_has_a_name_and_an_arn_or_neither" {
  assert {
    condition     = (var.approvals_table_arn == null) == (var.approvals_table_name == null)
    error_message = "Set approvals_table_name and approvals_table_arn together, or leave both null."
  }
}

# The record of every request. It holds a hash of the person's identifier, counts and times, never the identifier.
# It is kept: it is how you show that a request was met, and how a restore from backup knows what to erase again.
resource "aws_dynamodb_table" "audit" {
  name         = "${var.name_prefix}-erasure-audit"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "requestId"

  attribute {
    name = "requestId"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = var.kms_key_arn
  }
  point_in_time_recovery {
    enabled = true
  }
  deletion_protection_enabled = var.deletion_protection
  tags                        = var.tags
}

data "aws_iam_policy_document" "erase" {
  statement {
    sid       = "Baseline"
    actions   = ["dynamodb:DeleteItem", "dynamodb:GetItem"]
    resources = [var.baseline_table_arn]
  }
  statement {
    sid       = "WriteRate"
    actions   = ["dynamodb:Query", "dynamodb:BatchWriteItem", "dynamodb:DeleteItem"]
    resources = [var.rate_table_arn]
  }
  statement {
    sid       = "Audit"
    actions   = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.audit.arn]
  }
  dynamic "statement" {
    for_each = local.with_approvals ? [1] : []
    content {
      sid       = "Approvals"
      actions   = ["dynamodb:Scan", "dynamodb:UpdateItem"]
      resources = [var.approvals_table_arn]
    }
  }
  statement {
    sid = "Memory"
    actions = [
      "bedrock-agentcore:ListSessions",
      "bedrock-agentcore:ListEvents",
      "bedrock-agentcore:DeleteEvent",
      "bedrock-agentcore:ListMemoryRecords",
      "bedrock-agentcore:BatchDeleteMemoryRecords",
    ]
    resources = [var.memory_arn]
  }
  statement {
    sid       = "UseDataKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["dynamodb.${local.region}.amazonaws.com"]
    }
  }
}

module "erase" {
  source = "../lambda-function"

  name                = "${var.name_prefix}-gdpr-erasure"
  description         = "Erases one person's data from Memory, the memory guard tables and the approvals, and audits the request. Invoked with IAM only."
  tags                = var.tags
  package_file        = "${var.package_dir}/${local.build.functions["gdpr-erasure"].file}"
  handler             = local.build.functions["gdpr-erasure"].handler
  kms_key_arn         = var.kms_key_arn
  architecture        = var.architecture
  timeout_seconds     = var.timeout_seconds
  memory_size_mb      = var.memory_size_mb
  log_retention_days  = var.log_retention_days
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  environment = merge(
    {
      MEMORY_ID          = var.memory_id
      BASELINE_TABLE     = var.baseline_table_name
      RATE_TABLE         = var.rate_table_name
      AUDIT_TABLE        = aws_dynamodb_table.audit.name
      APPROVALS_MODE     = var.approvals_mode
      NAMESPACE_TEMPLATE = var.namespace_template
    },
    local.with_approvals ? { APPROVALS_TABLE = var.approvals_table_name } : {},
  )
  role_policies = { erase = data.aws_iam_policy_document.erase.json }
}

# What an operator role needs to start a request, and nothing else. Attach it to the role of whoever handles requests.
data "aws_iam_policy_document" "invoke" {
  statement {
    sid       = "StartErasure"
    actions   = ["lambda:InvokeFunction"]
    resources = [module.erase.arn]
  }
}
