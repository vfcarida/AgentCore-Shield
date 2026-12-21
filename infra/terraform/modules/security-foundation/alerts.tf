# One SNS topic for operational alerts, plus the drift-detection alarms and dashboard.
#
# The interceptors (memory guard, pin guard) take their ALERT_TOPIC_ARN from this topic's output, and the
# drift workflow (.github/workflows/drift-detection.yml, docs/DRIFT_DETECTION.md) publishes to it. The
# topic is encrypted with the data key; the key policy lets SNS and CloudWatch alarms use it.
resource "aws_sns_topic" "alerts" {
  name              = "${var.name_prefix}-alerts"
  kms_master_key_id = aws_kms_key.data.arn
  tags              = var.tags
}

data "aws_iam_policy_document" "alerts_topic" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sns:Publish", "sns:Subscribe"]
    resources = [aws_sns_topic.alerts.arn]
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
  # CloudWatch alarms of this account may publish. Principals of this account publish through IAM
  # (the drift role needs sns:Publish on this topic); nobody outside the account may.
  statement {
    sid       = "CloudWatchAlarmsPublish"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:cloudwatch:${local.region}:${local.account}:alarm:${var.name_prefix}-*"]
    }
  }
  # The policy-change rule below publishes here.
  dynamic "statement" {
    for_each = var.alert_on_policy_changes ? [1] : []
    content {
      sid       = "PolicyChangeRulePublishes"
      actions   = ["sns:Publish"]
      resources = [aws_sns_topic.alerts.arn]
      principals {
        type        = "Service"
        identifiers = ["events.amazonaws.com"]
      }
      condition {
        test     = "ArnEquals"
        variable = "aws:SourceArn"
        values   = ["arn:${local.partition}:events:${local.region}:${local.account}:rule/${var.name_prefix}-policy-changes"]
      }
    }
  }
}

resource "aws_sns_topic_policy" "alerts" {
  arn    = aws_sns_topic.alerts.arn
  policy = data.aws_iam_policy_document.alerts_topic.json
}

# Email subscriptions wait for the owner to confirm the first message.
resource "aws_sns_topic_subscription" "alerts_email" {
  for_each  = toset(var.alert_emails)
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

locals {
  drift_namespace = "AgentCoreShield/Drift"
  drift_metric    = "DriftDetected"
}

# The workflow publishes DriftDetected = 1 when a run finds drift and 0 when it finds none, once a run.
resource "aws_cloudwatch_metric_alarm" "drift_detected" {
  alarm_name          = "${var.name_prefix}-drift-detected"
  alarm_description   = "A drift-detection run found resources changed outside Terraform. See docs/DRIFT_DETECTION.md."
  namespace           = local.drift_namespace
  metric_name         = local.drift_metric
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  tags                = var.tags
}

# No data point for two days means the check is not running (skipped, broken role, or disabled workflow).
# A skipped run is not a pass, so silence must alarm too.
resource "aws_cloudwatch_metric_alarm" "drift_check_missing" {
  alarm_name          = "${var.name_prefix}-drift-check-missing"
  alarm_description   = "The drift check has not reported for two days. It may be skipped, failing before the report, or disabled."
  namespace           = local.drift_namespace
  metric_name         = local.drift_metric
  statistic           = "SampleCount"
  period              = 86400
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
  tags                = var.tags
}

resource "aws_cloudwatch_dashboard" "drift" {
  dashboard_name = "${var.name_prefix}-drift-detection"
  dashboard_body = jsonencode({
    widgets = [
      {
        type   = "metric"
        x      = 0
        y      = 0
        width  = 12
        height = 6
        properties = {
          title   = "Runs that found drift (daily maximum)"
          region  = local.region
          view    = "timeSeries"
          stat    = "Maximum"
          period  = 86400
          metrics = [[local.drift_namespace, local.drift_metric]]
          yAxis   = { left = { min = 0, max = 1 } }
        }
      },
      {
        type   = "metric"
        x      = 12
        y      = 0
        width  = 12
        height = 6
        properties = {
          title   = "Runs that reported (a gap means the check did not run)"
          region  = local.region
          view    = "timeSeries"
          stat    = "SampleCount"
          period  = 86400
          metrics = [[local.drift_namespace, local.drift_metric]]
        }
      },
      {
        type   = "alarm"
        x      = 0
        y      = 6
        width  = 24
        height = 3
        properties = {
          title  = "Drift alarms"
          alarms = [aws_cloudwatch_metric_alarm.drift_detected.arn, aws_cloudwatch_metric_alarm.drift_check_missing.arn]
        }
      },
    ]
  })
}

# Every call that can weaken the policy engine: UpdateGateway can switch ENFORCE to LOG_ONLY or detach the engine,
# and the policy calls can add or remove statements. The same actions as control-library/iam-scp/policy-mode-guard-scp.json
# (scripts/tests/test_policy_mode_guard.py keeps the lists equal). CloudTrail management events reach EventBridge in
# the Region of the call. Detection only: the SCP is what denies.
locals {
  policy_change_events = ["UpdateGateway", "DeleteGateway", "CreatePolicy", "UpdatePolicy", "DeletePolicy", "UpdatePolicyEngine", "DeletePolicyEngine"]
}
resource "aws_cloudwatch_event_rule" "policy_changes" {
  count       = var.alert_on_policy_changes ? 1 : 0
  name        = "${var.name_prefix}-policy-changes"
  description = "A Gateway, policy or policy engine was changed. See docs/RUNBOOK.md (Policy-mode change)."
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["bedrock-agentcore.amazonaws.com"]
      eventName   = local.policy_change_events
    }
  })
  tags = var.tags
}
resource "aws_cloudwatch_event_target" "policy_changes" {
  count     = var.alert_on_policy_changes ? 1 : 0
  rule      = aws_cloudwatch_event_rule.policy_changes[0].name
  target_id = "alerts-topic"
  arn       = aws_sns_topic.alerts.arn
}
