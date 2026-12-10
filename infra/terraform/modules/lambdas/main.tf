# The two Gateway interceptors as Lambda functions, with the data they need and optional ADOT tracing.
#
# - request-pipeline: the one REQUEST interceptor. It runs the schema pin guard, then the memory poisoning guard
#   (interceptors/request-pipeline). A Gateway accepts one REQUEST and one RESPONSE interceptor.
# - response-pii-scrubber: the RESPONSE interceptor.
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
  adot = var.adot_layer_arn != null

  # Same name as the bucket that gateway-policy creates, so the interceptor does not depend on that module.
  tool_schema_bucket = "${var.name_prefix}-tool-schemas-${local.account}-${local.region}"

  # ADOT settings (docs/ADOT_LAMBDA.md). The wrapper starts the collector layer and instruments boto3/botocore.
  # Traces go to X-Ray through the layer's own collector; metrics and logs are not exported by OTel.
  otel_env = {
    AWS_LAMBDA_EXEC_WRAPPER = "/opt/otel-instrument"
    OTEL_PROPAGATORS        = "tracecontext,baggage,xray"
    OTEL_TRACES_SAMPLER     = "parentbased_traceidratio"
    OTEL_TRACES_SAMPLER_ARG = tostring(var.adot_sampling_ratio)
    OTEL_METRICS_EXPORTER   = "none"
    OTEL_LOGS_EXPORTER      = "none"
  }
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
  deletion_protection_enabled = true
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

# ---- logs -----------------------------------------------------------------------------------
resource "aws_cloudwatch_log_group" "function" {
  for_each          = local.names
  name              = "/aws/lambda/${each.value}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

# ---- roles ----------------------------------------------------------------------------------
data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
  }
}

resource "aws_iam_role" "function" {
  for_each           = local.names
  name               = each.value
  assume_role_policy = data.aws_iam_policy_document.trust.json
  tags               = var.tags
}

data "aws_iam_policy_document" "base" {
  for_each = local.names
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.function[each.key].arn}:*"]
  }
  dynamic "statement" {
    for_each = local.adot ? [1] : []
    content {
      # X-Ray has no resource-level permissions for these actions (docs/adr/0001-wildcard-resources.md).
      sid       = "SendTraces"
      actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
      resources = ["*"]
    }
  }
}

resource "aws_iam_role_policy" "base" {
  for_each = local.names
  name     = "base"
  role     = aws_iam_role.function[each.key].id
  policy   = data.aws_iam_policy_document.base[each.key].json
}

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

resource "aws_iam_role_policy" "request" {
  name   = "request-pipeline"
  role   = aws_iam_role.function["request"].id
  policy = data.aws_iam_policy_document.request.json
}

# ---- functions ------------------------------------------------------------------------------
resource "aws_lambda_function" "request" {
  function_name    = local.names.request
  description      = "Gateway REQUEST interceptor: schema pin guard, then memory poisoning guard."
  role             = aws_iam_role.function["request"].arn
  runtime          = "python3.12"
  architectures    = [var.architecture]
  handler          = local.build.functions["request-pipeline"].handler
  filename         = "${var.package_dir}/${local.build.functions["request-pipeline"].file}"
  source_code_hash = filebase64sha256("${var.package_dir}/${local.build.functions["request-pipeline"].file}")
  timeout          = var.request_interceptor_timeout_seconds
  memory_size      = var.memory_size_mb
  layers           = local.adot ? [var.adot_layer_arn] : []
  kms_key_arn      = var.kms_key_arn
  tracing_config {
    mode = local.adot ? "Active" : "PassThrough"
  }
  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.function["request"].name
  }
  environment {
    variables = merge(
      {
        GATEWAY_NAME        = var.gateway_name
        PIN_STORE           = "ssm"
        PIN_SSM_PARAMETER   = aws_ssm_parameter.pins.name
        TOOL_SCHEMA_BUCKETS = local.tool_schema_bucket
        ALERT_TOPIC_ARN     = var.alert_topic_arn
        BASELINE_TABLE      = aws_dynamodb_table.baseline.name
        RATE_TABLE          = aws_dynamodb_table.rate.name
      },
      local.adot ? merge(local.otel_env, { OTEL_SERVICE_NAME = local.names.request }) : {},
    )
  }
  tags       = var.tags
  depends_on = [aws_iam_role_policy.base, aws_iam_role_policy.request]
}

resource "aws_lambda_function" "response" {
  function_name    = local.names.response
  description      = "Gateway RESPONSE interceptor: redacts secrets and personal data in tool responses."
  role             = aws_iam_role.function["response"].arn
  runtime          = "python3.12"
  architectures    = [var.architecture]
  handler          = local.build.functions["response-pii-scrubber"].handler
  filename         = "${var.package_dir}/${local.build.functions["response-pii-scrubber"].file}"
  source_code_hash = filebase64sha256("${var.package_dir}/${local.build.functions["response-pii-scrubber"].file}")
  timeout          = var.response_interceptor_timeout_seconds
  memory_size      = var.memory_size_mb
  layers           = local.adot ? [var.adot_layer_arn] : []
  kms_key_arn      = var.kms_key_arn
  tracing_config {
    mode = local.adot ? "Active" : "PassThrough"
  }
  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.function["response"].name
  }
  environment {
    variables = local.adot ? merge(local.otel_env, { OTEL_SERVICE_NAME = local.names.response }) : { SHIELD_LAMBDA = "response-pii-scrubber" }
  }
  tags       = var.tags
  depends_on = [aws_iam_role_policy.base]
}
