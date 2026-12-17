# Gateway canary (docs/CANARY.md): a CloudWatch Synthetics canary that sends one request to the MCP Gateway every few
# minutes with no credentials. A healthy, fail-closed Gateway answers 401 or 403 quickly; the run fails if it answers
# 2xx (an anonymous caller was accepted), anything else, or too slowly. An alarm watches the success percentage, and a
# silent canary counts as failing. Code: tools/canary.
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account     = data.aws_caller_identity.current.account_id
  region      = data.aws_region.current.region
  partition   = data.aws_partition.current.partition
  canary_name = "${var.name_prefix}-gw-canary"
  bucket      = "${var.name_prefix}-canary-${local.account}-${local.region}"
  schedule    = var.schedule_minutes == 1 ? "rate(1 minute)" : "rate(${var.schedule_minutes} minutes)"
  period      = var.schedule_minutes * 60
}

# ---- run artifacts -----------------------------------------------------------------------------------------------
resource "aws_s3_bucket" "artifacts" {
  bucket = local.bucket
  tags   = var.tags
}

resource "aws_s3_bucket_ownership_controls" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    id     = "expire-artifacts"
    status = "Enabled"
    filter {}
    expiration {
      days = var.artifact_retention_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]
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
}

resource "aws_s3_bucket_policy" "artifacts" {
  bucket     = aws_s3_bucket.artifacts.id
  policy     = data.aws_iam_policy_document.bucket.json
  depends_on = [aws_s3_bucket_public_access_block.artifacts]
}

# ---- the role ----------------------------------------------------------------------------------------------------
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

data "aws_iam_policy_document" "canary" {
  statement {
    sid       = "WriteArtifacts"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.artifacts.arn}/*"]
  }
  statement {
    sid       = "FindTheBucket"
    actions   = ["s3:GetBucketLocation"]
    resources = [aws_s3_bucket.artifacts.arn]
  }
  statement {
    sid     = "WriteLogs"
    actions = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [
      "arn:${local.partition}:logs:${local.region}:${local.account}:log-group:/aws/lambda/cwsyn-${local.canary_name}-*",
      "arn:${local.partition}:logs:${local.region}:${local.account}:log-group:/aws/lambda/cwsyn-${local.canary_name}-*:*",
    ]
  }
  # PutMetricData has no resource-level permissions. The condition limits it to the Synthetics namespace.
  statement {
    sid       = "PublishCanaryMetrics"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["CloudWatchSynthetics"]
    }
  }
  statement {
    sid       = "UseArtifactKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${local.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "canary" {
  name               = "${var.name_prefix}-canary"
  assume_role_policy = data.aws_iam_policy_document.trust.json
  tags               = var.tags
}

resource "aws_iam_role_policy" "canary" {
  name   = "canary"
  role   = aws_iam_role.canary.id
  policy = data.aws_iam_policy_document.canary.json
}

# ---- the canary --------------------------------------------------------------------------------------------------
resource "aws_synthetics_canary" "gateway" {
  name                 = local.canary_name
  artifact_s3_location = "s3://${aws_s3_bucket.artifacts.id}/"
  execution_role_arn   = aws_iam_role.canary.arn
  handler              = "gateway_canary.handler"
  zip_file             = var.package_file
  runtime_version      = "syn-python-selenium-14.0"
  start_canary         = true
  delete_lambda        = true
  tags                 = var.tags

  schedule {
    expression = local.schedule
  }

  run_config {
    timeout_in_seconds = var.timeout_seconds
    memory_in_mb       = var.memory_size_mb
    active_tracing     = false
    environment_variables = {
      GATEWAY_URL = var.gateway_url
      LATENCY_MS  = tostring(var.latency_ms)
    }
  }

  artifact_config {
    s3_encryption {
      encryption_mode = "SSE_KMS"
      kms_key_arn     = var.kms_key_arn
    }
  }

  depends_on = [aws_iam_role_policy.canary, aws_s3_bucket_policy.artifacts]
}

# ---- the alarm and the dashboard ---------------------------------------------------------------------------------
# A canary that stops running sends no data. Missing data counts as failing: silence is not a pass.
resource "aws_cloudwatch_metric_alarm" "failure" {
  alarm_name          = "${var.name_prefix}-canary-failure"
  alarm_description   = "The Gateway canary ${local.canary_name} succeeded in less than ${var.success_threshold_pct} percent of its runs, or stopped reporting. docs/RUNBOOK.md has the steps."
  namespace           = "CloudWatchSynthetics"
  metric_name         = "SuccessPercent"
  dimensions          = { CanaryName = aws_synthetics_canary.gateway.name }
  statistic           = "Average"
  period              = local.period
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  comparison_operator = "LessThanThreshold"
  threshold           = var.success_threshold_pct
  treat_missing_data  = "breaching"
  alarm_actions       = [var.alarm_topic_arn]
  ok_actions          = [var.alarm_topic_arn]
  tags                = var.tags
}

resource "aws_cloudwatch_dashboard" "canary" {
  dashboard_name = "${var.name_prefix}-canary"
  dashboard_body = jsonencode({
    widgets = [
      {
        type = "metric", x = 0, y = 0, width = 12, height = 6
        properties = {
          title   = "Success of the runs (%)"
          region  = local.region
          view    = "timeSeries"
          stat    = "Average"
          period  = local.period
          yAxis   = { left = { min = 0, max = 100 } }
          metrics = [["CloudWatchSynthetics", "SuccessPercent", "CanaryName", aws_synthetics_canary.gateway.name]]
          annotations = {
            horizontal = [{ label = "Alarm threshold", value = var.success_threshold_pct }]
          }
        }
      },
      {
        type = "metric", x = 12, y = 0, width = 12, height = 6
        properties = {
          title   = "Run duration (ms, includes the start-up of the run)"
          region  = local.region
          view    = "timeSeries"
          stat    = "Average"
          period  = local.period
          metrics = [["CloudWatchSynthetics", "Duration", "CanaryName", aws_synthetics_canary.gateway.name]]
        }
      },
      {
        type = "metric", x = 0, y = 6, width = 12, height = 6
        properties = {
          title   = "Failed runs"
          region  = local.region
          view    = "timeSeries"
          stat    = "Sum"
          period  = local.period
          metrics = [["CloudWatchSynthetics", "Failed", "CanaryName", aws_synthetics_canary.gateway.name]]
        }
      },
      {
        type = "alarm", x = 12, y = 6, width = 12, height = 6
        properties = {
          title  = "Alarm"
          alarms = [aws_cloudwatch_metric_alarm.failure.arn]
        }
      },
    ]
  })
}
