# The MCP tool Lambda (tools/mcp-lambdas) and the five DynamoDB tables it serves. One function sits behind all the
# Gateway Lambda targets: the Gateway passes the qualified tool name in the client context. The approvals table
# (human approval tokens) belongs to the hitl module, which passes it in.
#
# The data is synthetic (customers, orders, claims, public issues, a private repository). The tables are PAY_PER_REQUEST,
# encrypted with the project key and have point-in-time recovery; they have no deletion protection because they hold demo data.
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition
  build     = jsondecode(file("${var.package_dir}/manifest.json"))
  fn        = local.build.functions["mcp-tools"]

  # Table name -> partition key (tools/mcp-lambdas/seed.py TABLE_KEYS).
  tables = {
    customers = "customerId"
    orders    = "orderId"
    claims    = "claimId"
    issues    = "issueId"
    repo      = "repoPath"
  }
}

check "package_matches_the_build" {
  assert {
    condition     = local.build.architecture == var.architecture
    error_message = "The packages were built for ${local.build.architecture} but architecture is ${var.architecture}. Run scripts/build_lambdas.py --arch ${var.architecture}."
  }
}

resource "aws_dynamodb_table" "tool" {
  for_each     = local.tables
  name         = "${var.name_prefix}-tools-${each.key}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = each.value
  attribute {
    name = each.value
    type = "S"
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = var.kms_key_arn
  }
  point_in_time_recovery {
    enabled = true
  }
  tags = var.tags
}

# Least privilege by table, from what tools.py does with each one.
data "aws_iam_policy_document" "tools" {
  statement {
    sid       = "ReadCustomersAndIssues"
    actions   = ["dynamodb:GetItem"]
    resources = [aws_dynamodb_table.tool["customers"].arn, aws_dynamodb_table.tool["issues"].arn]
  }
  statement {
    sid       = "RefundsAndClaims"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.tool["orders"].arn, aws_dynamodb_table.tool["claims"].arn]
  }
  statement {
    sid       = "WriteRepoFiles"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.tool["repo"].arn]
  }
  # Spend a human approval token: look it up by its hash, then mark it used.
  statement {
    sid       = "SpendApprovals"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [var.approvals_table_arn]
  }
  statement {
    sid       = "FindApprovalByTokenHash"
    actions   = ["dynamodb:Query"]
    resources = ["${var.approvals_table_arn}/index/token-hash-index"]
  }
  # The claim compliance check applies the pinned guardrail to the stored claim text. A guardrail with a cross-Region
  # profile also needs the permission on that profile in each destination Region, and its Automated Reasoning policy
  # needs InvokeAutomatedReasoningPolicy: without them ApplyGuardrail answered ValidationException (first live run).
  dynamic "statement" {
    for_each = var.guardrail_arn == null ? [] : [1]
    content {
      sid     = "ApplyClaimGuardrail"
      actions = ["bedrock:ApplyGuardrail"]
      resources = concat(
        [var.guardrail_arn],
        var.guardrail_profile_id == null ? [] : ["arn:${local.partition}:bedrock:*:${data.aws_caller_identity.current.account_id}:guardrail-profile/${var.guardrail_profile_id}"],
      )
    }
  }
  # The guardrail and its Automated Reasoning policy are encrypted with the data key; Bedrock decrypts them with the
  # caller's permission.
  dynamic "statement" {
    for_each = var.guardrail_arn == null ? [] : [1]
    content {
      sid       = "DecryptGuardrail"
      actions   = ["kms:Decrypt"]
      resources = [var.kms_key_arn]
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["bedrock.${local.region}.amazonaws.com"]
      }
    }
  }
  dynamic "statement" {
    for_each = var.guardrail_arn == null || var.automated_reasoning_policy_version_arn == null ? [] : [1]
    content {
      sid       = "InvokeClaimReasoningPolicy"
      actions   = ["bedrock:InvokeAutomatedReasoningPolicy"]
      resources = [var.automated_reasoning_policy_version_arn]
    }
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

module "function" {
  source = "../lambda-function"

  name                = "${var.name_prefix}-mcp-tools"
  description         = "MCP tools behind the Gateway Lambda targets: customers, claims, refunds, payments, issues and repository files."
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
      CUSTOMERS_TABLE = aws_dynamodb_table.tool["customers"].name
      ORDERS_TABLE    = aws_dynamodb_table.tool["orders"].name
      CLAIMS_TABLE    = aws_dynamodb_table.tool["claims"].name
      ISSUES_TABLE    = aws_dynamodb_table.tool["issues"].name
      REPO_TABLE      = aws_dynamodb_table.tool["repo"].name
      APPROVALS_TABLE = var.approvals_table_name
    },
    var.enable_adversarial_fixtures ? { ADVERSARIAL_FIXTURES = "enabled" } : {},
    var.guardrail_arn == null ? {} : { GUARDRAIL_ID = var.guardrail_arn, GUARDRAIL_VERSION = var.guardrail_version },
  )
  role_policies = { tools = data.aws_iam_policy_document.tools.json }
}
