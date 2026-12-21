# The two Gateway interceptors as Lambda functions, with the data they need and optional ADOT tracing.
#
# - request-pipeline: the one REQUEST interceptor. It runs the schema pin guard, then the memory poisoning guard
#   (interceptors/request-pipeline). A Gateway accepts one REQUEST and one RESPONSE interceptor.
# - response-pii-scrubber: the RESPONSE interceptor.
# - tenant-claim: the Cognito pre token generation trigger that puts the tenant_id claim into the access token.
#
# The code comes from scripts/build_lambdas.py (dist/lambdas/). The functions take their settings from environment
# variables only; no secret is involved. See docs/ADOT_LAMBDA.md for the tracing layer and how to measure its cost.
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  region    = data.aws_region.current.region

  build = jsondecode(file("${var.package_dir}/manifest.json"))
  pins  = file("${var.package_dir}/pins.json")

  names = {
    request  = "${var.name_prefix}-request-pipeline"
    response = "${var.name_prefix}-response-pii-scrubber"
  }

  # Same name as the bucket that gateway-policy creates, so the interceptor does not depend on that module.
  tool_schema_bucket = "${var.name_prefix}-tool-schemas-${local.account}-${local.region}"
}

check "package_matches_the_build" {
  assert {
    condition     = local.build.architecture == var.architecture
    error_message = "The packages were built for ${local.build.architecture} but architecture is ${var.architecture}. Run scripts/build_lambdas.py --arch ${var.architecture}."
  }
}

# ---- data the guards use --------------------------------------------------------------------
# Per-actor baseline embedding. The key is <tenantId>#<actorId>.
resource "aws_dynamodb_table" "baseline" {
  name         = "${var.name_prefix}-memory-baseline"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  attribute {
    name = "pk"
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

# Sliding-window write counter: one short-lived item per write, expired by TTL.
resource "aws_dynamodb_table" "rate" {
  name         = "${var.name_prefix}-memory-write-rate"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"
  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = var.kms_key_arn
  }
  tags = var.tags
}

# The tool definition fingerprints that the pin guard compares with the live Gateway targets
# (built from tools/mcp-lambdas/schemas by scripts/build_lambdas.py). A standard parameter holds 4 KB.
resource "aws_ssm_parameter" "pins" {
  name        = "/${var.name_prefix}/pins/mcp-tools"
  description = "Tool definition fingerprints for the schema pin guard."
  type        = "String"
  tier        = length(local.pins) > 4096 ? "Advanced" : "Standard"
  value       = local.pins
  tags        = var.tags
}

# ---- roles --------------------------------------------------------------------------------
# The role of each function, its log group and the base policy come from ../lambda-function. This is the policy that only
# the request interceptor needs.
data "aws_iam_policy_document" "request" {
  statement {
    sid       = "ReadPins"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.pins.arn]
  }
  # Read the live Gateway targets. ListGateways has no resource-level permission.
  statement {
    sid       = "ListGateways"
    actions   = ["bedrock-agentcore:ListGateways"]
    resources = ["*"]
  }
  statement {
    sid       = "ReadGatewayTargets"
    actions   = ["bedrock-agentcore:GetGateway", "bedrock-agentcore:ListGatewayTargets", "bedrock-agentcore:GetGatewayTarget"]
    resources = ["arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:gateway/*"]
  }
  statement {
    sid       = "ReadToolSchemas"
    actions   = ["s3:GetObject"]
    resources = ["arn:${local.partition}:s3:::${local.tool_schema_bucket}/tool-schemas/*"]
  }
  statement {
    sid       = "Baseline"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.baseline.arn]
  }
  statement {
    sid       = "WriteRate"
    actions   = ["dynamodb:PutItem", "dynamodb:Query"]
    resources = [aws_dynamodb_table.rate.arn]
  }
  statement {
    sid       = "Embed"
    actions   = ["bedrock:InvokeModel"]
    resources = ["arn:${local.partition}:bedrock:${local.region}::foundation-model/${var.embedding_model_id}"]
  }
  statement {
    sid       = "Alert"
    actions   = ["sns:Publish"]
    resources = [var.alert_topic_arn]
  }
  statement {
    sid       = "UseDataKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [var.kms_key_arn, coalesce(var.alert_topic_kms_key_arn, var.kms_key_arn)]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["dynamodb.${local.region}.amazonaws.com", "s3.${local.region}.amazonaws.com", "sns.${local.region}.amazonaws.com"]
    }
  }
}


# ---- functions: the shared function module adds the log group, the role and the optional ADOT layer ---------------------
module "request" {
  source = "../lambda-function"

  name                = local.names.request
  description         = "Gateway REQUEST interceptor: schema pin guard, then memory poisoning guard."
  tags                = var.tags
  package_file        = "${var.package_dir}/${local.build.functions["request-pipeline"].file}"
  handler             = local.build.functions["request-pipeline"].handler
  kms_key_arn         = var.kms_key_arn
  architecture        = var.architecture
  timeout_seconds     = var.request_interceptor_timeout_seconds
  memory_size_mb      = var.memory_size_mb
  log_retention_days  = var.log_retention_days
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  environment = {
    GATEWAY_NAME        = var.gateway_name
    PIN_STORE           = "ssm"
    PIN_SSM_PARAMETER   = aws_ssm_parameter.pins.name
    TOOL_SCHEMA_BUCKETS = local.tool_schema_bucket
    ALERT_TOPIC_ARN     = var.alert_topic_arn
    BASELINE_TABLE      = aws_dynamodb_table.baseline.name
    RATE_TABLE          = aws_dynamodb_table.rate.name
  }
  role_policies = { "request-pipeline" = data.aws_iam_policy_document.request.json }
}

module "response" {
  source = "../lambda-function"

  name                = local.names.response
  description         = "Gateway RESPONSE interceptor: redacts secrets and personal data in tool responses."
  tags                = var.tags
  package_file        = "${var.package_dir}/${local.build.functions["response-pii-scrubber"].file}"
  handler             = local.build.functions["response-pii-scrubber"].handler
  kms_key_arn         = var.kms_key_arn
  architecture        = var.architecture
  timeout_seconds     = var.response_interceptor_timeout_seconds
  memory_size_mb      = var.memory_size_mb
  log_retention_days  = var.log_retention_days
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  environment         = { SHIELD_LAMBDA = "response-pii-scrubber" }
}

# Cognito pre token generation trigger: puts custom:tenant_id into the access token as tenant_id, the claim the
# interceptors and the Cedar tenant rules read. Cognito waits 5 seconds for it, so it has no dependencies and no ADOT.
module "tenant_claim" {
  source = "../lambda-function"

  name               = "${var.name_prefix}-tenant-claim"
  description        = "Cognito pre token generation trigger: the tenant_id claim from custom:tenant_id."
  tags               = var.tags
  package_file       = "${var.package_dir}/${local.build.functions["tenant-claim"].file}"
  handler            = local.build.functions["tenant-claim"].handler
  kms_key_arn        = var.kms_key_arn
  architecture       = var.architecture
  timeout_seconds    = 5
  memory_size_mb     = 256
  log_retention_days = var.log_retention_days
  environment        = { SHIELD_LAMBDA = "tenant-claim" }
}

# The functions used to be resources of this module. These keep their state addresses when the module is applied over
# an earlier version.
moved {
  from = aws_cloudwatch_log_group.function["request"]
  to   = module.request.aws_cloudwatch_log_group.this
}
moved {
  from = aws_cloudwatch_log_group.function["response"]
  to   = module.response.aws_cloudwatch_log_group.this
}
moved {
  from = aws_iam_role.function["request"]
  to   = module.request.aws_iam_role.this
}
moved {
  from = aws_iam_role.function["response"]
  to   = module.response.aws_iam_role.this
}
moved {
  from = aws_iam_role_policy.base["request"]
  to   = module.request.aws_iam_role_policy.base
}
moved {
  from = aws_iam_role_policy.base["response"]
  to   = module.response.aws_iam_role_policy.base
}
moved {
  from = aws_iam_role_policy.request
  to   = module.request.aws_iam_role_policy.extra["request-pipeline"]
}
moved {
  from = aws_lambda_function.request
  to   = module.request.aws_lambda_function.this
}
moved {
  from = aws_lambda_function.response
  to   = module.response.aws_lambda_function.this
}