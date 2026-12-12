# One Lambda function with its log group, its role and the optional ADOT tracing layer. The modules mcp-tools,
# hitl and registry-publisher use it, so the function settings (Python 3.12, JSON logs, encrypted environment,
# least-privilege role, ADOT) are the same everywhere. docs/ADOT_LAMBDA.md describes the layer.
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  adot      = var.adot_layer_arn != null

  # Wrapper, propagators, a parent-based sampler, no metric or log export. `xray` is not a valid
  # OTEL_TRACES_EXPORTER: the layer's collector sends the traces to X-Ray.
  otel_env = local.adot ? {
    AWS_LAMBDA_EXEC_WRAPPER = "/opt/otel-instrument"
    OTEL_SERVICE_NAME       = var.name
    OTEL_PROPAGATORS        = "tracecontext,baggage,xray"
    OTEL_TRACES_SAMPLER     = "parentbased_traceidratio"
    OTEL_TRACES_SAMPLER_ARG = tostring(var.adot_sampling_ratio)
    OTEL_METRICS_EXPORTER   = "none"
    OTEL_LOGS_EXPORTER      = "none"
  } : {}
}

resource "aws_cloudwatch_log_group" "this" {
  name              = "/aws/lambda/${var.name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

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

resource "aws_iam_role" "this" {
  name               = var.name
  assume_role_policy = data.aws_iam_policy_document.trust.json
  tags               = var.tags
}

data "aws_iam_policy_document" "base" {
  statement {
    sid       = "WriteOwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.this.arn}:*"]
  }
  # With a customer managed key on the environment variables, the function decrypts them with its own role at start.
  statement {
    sid       = "DecryptEnvironment"
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["lambda.${data.aws_region.current.region}.amazonaws.com"]
    }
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
  name   = "base"
  role   = aws_iam_role.this.id
  policy = data.aws_iam_policy_document.base.json
}

# The keys are fixed by the caller; the documents may be unknown until apply.
resource "aws_iam_role_policy" "extra" {
  for_each = var.role_policies
  name     = each.key
  role     = aws_iam_role.this.id
  policy   = each.value
}

resource "aws_lambda_function" "this" {
  function_name    = var.name
  description      = var.description
  role             = aws_iam_role.this.arn
  runtime          = "python3.12"
  architectures    = [var.architecture]
  handler          = var.handler
  filename         = var.package_file
  source_code_hash = filebase64sha256(var.package_file)
  timeout          = var.timeout_seconds
  memory_size      = var.memory_size_mb
  layers           = local.adot ? [var.adot_layer_arn] : []
  kms_key_arn      = var.kms_key_arn
  tracing_config {
    mode = local.adot ? "Active" : "PassThrough"
  }
  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.this.name
  }
  environment {
    variables = merge(var.environment, local.otel_env)
  }
  tags       = var.tags
  depends_on = [aws_iam_role_policy.base, aws_iam_role_policy.extra]
}
