# SLO dashboard and burn-rate alarms for the MCP Gateway (docs/SLO.md).
#
# SLIs come from the metrics AgentCore publishes by default in AWS/Bedrock-AgentCore (Invocations, SystemErrors,
# UserErrors, Throttles, Duration, TargetExecutionTime). Nothing in the code publishes a custom metric for them.
#
# - Availability = 1 - SystemErrors / Invocations. Client errors (4xx, including policy denials) are not failures of
#   the service, so they do not spend the budget. Throttles are shown, and do not spend it either.
# - Latency = p99 of Duration, the whole request including the interceptors and the target.
#
# Alarms follow the multiwindow burn-rate method: an alarm fires only when a long and a short window both burn the
# error budget faster than the given rate, so a short blip does not page and a real outage does not wait.
data "aws_region" "current" {}

locals {
  region = data.aws_region.current.region
  # Rounded: 100 - 99.9 is 0.10000000000000142 in floating point, and that would end up in thresholds and titles.
  budget_pct = floor((100 - var.availability_target_pct) * 1000 + 0.5) / 1000
  ns         = "AWS/Bedrock-AgentCore"
  dim        = ["Resource", var.gateway_arn]

  fast_threshold = floor(var.fast_burn_rate * local.budget_pct * 1000 + 0.5) / 1000
  slow_threshold = floor(var.slow_burn_rate * local.budget_pct * 1000 + 0.5) / 1000

  # One window of each burn-rate alarm: [long, short] in seconds.
  fast_windows = { long = 3600, short = 300 }
  slow_windows = { long = 21600, short = 1800 }

  # The security alarm joins whatever signals exist: a spike of policy denials and the drift alarm.
  security_parts = compact([
    var.include_policy ? aws_cloudwatch_metric_alarm.policy_deny[0].alarm_name : null,
    var.drift_alarm_name,
  ])
  policy_deny_dimensions = coalesce(var.policy_deny_dimensions, { OperationName = "AuthorizeAction", PolicyEngine = var.policy_engine_id })

  have_funcs = length(var.function_names) > 0

  # A search that does not need the dimension sets: AgentCore publishes Runtime, Memory and Policy metrics in this
  # namespace, and the Region and resource names carry this stack's prefix. The terms are matched against the
  # namespace, the metric name and the dimension values (docs/SLO.md).
  search = {
    runtime = "Namespace=\"${local.ns}\" runtime ${var.name_prefix}"
    memory  = "Namespace=\"${local.ns}\" memory ${var.name_prefix}"
    policy  = "Namespace=\"${local.ns}\" ${var.name_prefix}"
  }

  # The dashboard is a list of rows of two widgets. Each row gets its own y, so a row that is left out leaves no gap.
  lambda_row = [for _ in range(local.have_funcs ? 1 : 0) : {
    widgets = [
      {
        type   = "metric"
        x      = 0
        width  = 12
        height = 6
        properties = {
          title   = "Functions: p99 duration (ms)"
          region  = local.region
          view    = "timeSeries"
          period  = 300
          metrics = [for n in var.function_names : ["AWS/Lambda", "Duration", "FunctionName", n, { stat = "p99", label = n }]]
        }
      },
      {
        type   = "metric"
        x      = 12
        width  = 12
        height = 6
        properties = {
          title  = "Functions: errors and throttles"
          region = local.region
          view   = "timeSeries"
          period = 300
          stat   = "Sum"
          metrics = concat(
            [for n in var.function_names : ["AWS/Lambda", "Errors", "FunctionName", n, { label = "${n} errors" }]],
            [for n in var.function_names : ["AWS/Lambda", "Throttles", "FunctionName", n, { label = "${n} throttles" }]],
          )
        }
      },
    ]
  }]

  runtime_memory_row = [for _ in range(var.include_agentcore_layers ? 1 : 0) : {
    widgets = [
      {
        type   = "metric"
        x      = 0
        width  = 12
        height = 6
        properties = {
          title  = "AgentCore Runtime: latency p99 and errors (every runtime of this stack)"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            [{ expression = "SEARCH(' ${local.search.runtime} MetricName=\"Latency\" ', 'p99', 300)", id = "rtLatency", label = "Latency p99 (ms)" }],
            [{ expression = "SEARCH(' ${local.search.runtime} MetricName=\"OverheadLatency\" ', 'p99', 300)", id = "rtOverhead", label = "Platform overhead p99 (ms)" }],
            [{ expression = "SEARCH(' ${local.search.runtime} MetricName=\"SystemErrors\" ', 'Sum', 300)", id = "rtErrors", label = "System errors", yAxis = "right" }],
            [{ expression = "SEARCH(' ${local.search.runtime} MetricName=\"Throttles\" ', 'Sum', 300)", id = "rtThrottles", label = "Throttles", yAxis = "right" }],
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        width  = 12
        height = 6
        properties = {
          title  = "AgentCore Memory: latency p99 and errors"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            [{ expression = "SEARCH(' ${local.search.memory} MetricName=\"Latency\" ', 'p99', 300)", id = "memLatency", label = "Latency p99 (ms)" }],
            [{ expression = "SEARCH(' ${local.search.memory} MetricName=\"Errors\" ', 'Sum', 300)", id = "memErrors", label = "Errors", yAxis = "right" }],
            [{ expression = "SEARCH(' ${local.search.memory} MetricName=\"Throttles\" ', 'Sum', 300)", id = "memThrottles", label = "Throttles", yAxis = "right" }],
          ]
        }
      },
    ]
  }]

  policy_row = [for _ in range(var.include_agentcore_layers ? 1 : 0) : {
    widgets = [
      {
        type   = "metric"
        x      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Policy engine: allowed and denied decisions"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            [{ expression = "SEARCH(' ${local.search.policy} MetricName=\"AllowDecisions\" ', 'Sum', 300)", id = "polAllow", label = "Allowed" }],
            [{ expression = "SEARCH(' ${local.search.policy} MetricName=\"DenyDecisions\" ', 'Sum', 300)", id = "polDeny", label = "Denied" }],
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        width  = 12
        height = 6
        properties = {
          title  = "Policy engine: guardrail evaluation time (p99, ms)"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            [{ expression = "SEARCH(' ${local.search.policy} MetricName=\"GuardrailLatency\" ', 'p99', 300)", id = "polGuard", label = "Guardrail latency p99 (ms)" }],
          ]
        }
      },
    ]
  }]

  hitl_row = [for _ in range(var.include_hitl ? 1 : 0) : {
    widgets = [
      {
        type   = "metric"
        x      = 0
        width  = 12
        height = 6
        properties = {
          title  = "Approval state machine (executions)"
          region = local.region
          view   = "timeSeries"
          stat   = "Sum"
          period = 300
          metrics = [
            for m in ["ExecutionsStarted", "ExecutionsSucceeded", "ExecutionsFailed", "ExecutionsTimedOut", "ExecutionsAborted"] :
            ["AWS/States", m, "StateMachineArn", var.state_machine_arn]
          ]
        }
      },
      {
        type   = "metric"
        x      = 12
        width  = 12
        height = 6
        properties = {
          title  = "Approval API (5xx and p99 latency)"
          region = local.region
          view   = "timeSeries"
          period = 300
          metrics = [
            ["AWS/ApiGateway", "5xx", "ApiId", var.approval_api_id, { stat = "Sum", label = "5xx" }],
            ["AWS/ApiGateway", "Latency", "ApiId", var.approval_api_id, { stat = "p99", label = "p99 latency (ms)", yAxis = "right" }],
          ]
        }
      },
    ]
  }]

  alarm_arns = concat(
    [
      aws_cloudwatch_composite_alarm.error_burn_fast.arn,
      aws_cloudwatch_composite_alarm.error_burn_slow.arn,
      aws_cloudwatch_metric_alarm.latency.arn,
    ],
    aws_cloudwatch_composite_alarm.security[*].arn,
    aws_cloudwatch_metric_alarm.no_traffic[*].arn,
  )

  rows = concat(
    [
      {
        widgets = [
          {
            type   = "metric"
            x      = 0
            width  = 12
            height = 6
            properties = {
              title  = "Availability SLO (target ${var.availability_target_pct}%)"
              region = local.region
              view   = "timeSeries"
              period = 300
              metrics = [
                [local.ns, "Invocations", local.dim[0], local.dim[1], { id = "requests", stat = "Sum", visible = false }],
                [local.ns, "SystemErrors", local.dim[0], local.dim[1], { id = "errors", stat = "Sum", visible = false }],
                [{ expression = "100 * (1 - errors / requests)", label = "Availability (%)", id = "availability" }],
              ]
              yAxis       = { left = { min = 90, max = 100 } }
              annotations = { horizontal = [{ label = "SLO ${var.availability_target_pct}%", value = var.availability_target_pct }] }
            }
          },
          {
            type   = "metric"
            x      = 12
            width  = 12
            height = 6
            properties = {
              title  = "Error rate (budget ${local.budget_pct}%; fast burn ${local.fast_threshold}%)"
              region = local.region
              view   = "timeSeries"
              period = 300
              metrics = [
                [local.ns, "Invocations", local.dim[0], local.dim[1], { id = "requests", stat = "Sum", visible = false }],
                [local.ns, "SystemErrors", local.dim[0], local.dim[1], { id = "errors", stat = "Sum", visible = false }],
                [{ expression = "100 * errors / requests", label = "Error rate (%)", id = "rate" }],
              ]
              yAxis = { left = { min = 0 } }
              annotations = {
                horizontal = [
                  { label = "Budget", value = local.budget_pct },
                  { label = "Fast burn", value = local.fast_threshold },
                ]
              }
            }
          },
        ]
      },
      {
        widgets = [
          {
            type   = "metric"
            x      = 0
            width  = 12
            height = 6
            properties = {
              title  = "Request duration, p50 and p99 (target p99 < ${var.latency_slo_ms} ms)"
              region = local.region
              view   = "timeSeries"
              period = 300
              metrics = [
                [local.ns, "Duration", local.dim[0], local.dim[1], { stat = "p50", label = "p50" }],
                [local.ns, "Duration", local.dim[0], local.dim[1], { stat = "p99", label = "p99" }],
              ]
              yAxis       = { left = { min = 0 } }
              annotations = { horizontal = [{ label = "SLO", value = var.latency_slo_ms }] }
            }
          },
          {
            type   = "metric"
            x      = 12
            width  = 12
            height = 6
            properties = {
              title  = "Where the time goes: first byte vs target (p99, ms)"
              region = local.region
              view   = "timeSeries"
              period = 300
              metrics = [
                [local.ns, "Latency", local.dim[0], local.dim[1], { stat = "p99", label = "Time to first byte" }],
                [local.ns, "TargetExecutionTime", local.dim[0], local.dim[1], { stat = "p99", label = "Target (Lambda) execution" }],
              ]
            }
          },
        ]
      },
    ],
    local.lambda_row,
    local.runtime_memory_row,
    local.policy_row,
    local.hitl_row,
    [
      {
        widgets = [
          {
            type   = "metric"
            x      = 0
            width  = 12
            height = 6
            properties = {
              title  = "Traffic and failures"
              region = local.region
              view   = "timeSeries"
              period = 300
              stat   = "Sum"
              metrics = [
                [local.ns, "Invocations", local.dim[0], local.dim[1]],
                [local.ns, "SystemErrors", local.dim[0], local.dim[1]],
                [local.ns, "UserErrors", local.dim[0], local.dim[1]],
                [local.ns, "Throttles", local.dim[0], local.dim[1]],
              ]
            }
          },
          {
            type   = "alarm"
            x      = 12
            width  = 12
            height = 6
            properties = {
              title  = "SLO alarms"
              alarms = local.alarm_arns
            }
          },
        ]
      },
    ],
  )
}

# ---- alarms -----------------------------------------------------------------------------------------
# The two windows of each burn-rate alarm are separate alarms without actions. A composite alarm needs both.
resource "aws_cloudwatch_metric_alarm" "error_burn" {
  for_each = merge(
    { for k, p in local.fast_windows : "fast-${k}" => { period = p, threshold = local.fast_threshold, rate = var.fast_burn_rate } },
    { for k, p in local.slow_windows : "slow-${k}" => { period = p, threshold = local.slow_threshold, rate = var.slow_burn_rate } },
  )
  alarm_name          = "${var.name_prefix}-slo-error-burn-${each.key}"
  alarm_description   = "Gateway error rate over ${each.value.period / 60} minutes is above ${each.value.threshold} percent, ${each.value.rate} times the error budget of ${local.budget_pct} percent. One window of a burn-rate alarm; the composite alarm decides."
  comparison_operator = "GreaterThanThreshold"
  threshold           = each.value.threshold
  evaluation_periods  = 1
  datapoints_to_alarm = 1
  # No traffic means no data, and no traffic is not an outage of the service.
  treat_missing_data = "notBreaching"
  tags               = var.tags

  metric_query {
    id          = "rate"
    expression  = "100 * errors / requests"
    label       = "Error rate (%)"
    return_data = true
  }
  metric_query {
    id = "errors"
    metric {
      namespace   = local.ns
      metric_name = "SystemErrors"
      period      = each.value.period
      stat        = "Sum"
      dimensions  = { Resource = var.gateway_arn }
    }
  }
  metric_query {
    id = "requests"
    metric {
      namespace   = local.ns
      metric_name = "Invocations"
      period      = each.value.period
      stat        = "Sum"
      dimensions  = { Resource = var.gateway_arn }
    }
  }
}

resource "aws_cloudwatch_composite_alarm" "error_burn_fast" {
  alarm_name        = "${var.name_prefix}-slo-error-burn-fast"
  alarm_description = "Page: the Gateway spends its ${var.availability_target_pct} percent availability budget ${var.fast_burn_rate} times too fast (1 hour and 5 minute windows)."
  alarm_rule        = "ALARM(${aws_cloudwatch_metric_alarm.error_burn["fast-long"].alarm_name}) AND ALARM(${aws_cloudwatch_metric_alarm.error_burn["fast-short"].alarm_name})"
  alarm_actions     = [var.alarm_topic_arn]
  tags              = var.tags
}

resource "aws_cloudwatch_composite_alarm" "error_burn_slow" {
  alarm_name        = "${var.name_prefix}-slo-error-burn-slow"
  alarm_description = "Warning: the Gateway spends its ${var.availability_target_pct} percent availability budget ${var.slow_burn_rate} times too fast (6 hour and 30 minute windows)."
  alarm_rule        = "ALARM(${aws_cloudwatch_metric_alarm.error_burn["slow-long"].alarm_name}) AND ALARM(${aws_cloudwatch_metric_alarm.error_burn["slow-short"].alarm_name})"
  alarm_actions     = [var.alarm_topic_arn]
  tags              = var.tags
}

# Three consecutive 5-minute periods above the target: a sustained slowdown, not one slow call.
resource "aws_cloudwatch_metric_alarm" "latency" {
  alarm_name          = "${var.name_prefix}-slo-latency-p99"
  alarm_description   = "Gateway p99 request duration is above ${var.latency_slo_ms} ms for 15 minutes."
  namespace           = local.ns
  metric_name         = "Duration"
  dimensions          = { Resource = var.gateway_arn }
  extended_statistic  = "p99"
  period              = 300
  evaluation_periods  = 3
  datapoints_to_alarm = 3
  threshold           = var.latency_slo_ms
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [var.alarm_topic_arn]
  tags                = var.tags
}

# A spike of denied tool calls: a prompt-injection campaign, a stolen token, or a policy that is too strict.
# The 4xx errors of the SLO do not show it, because a denial is the control working.
resource "aws_cloudwatch_metric_alarm" "policy_deny" {
  count               = var.include_policy ? 1 : 0
  alarm_name          = "${var.name_prefix}-security-policy-denies"
  alarm_description   = "More than ${var.policy_deny_threshold} tool calls denied by the policy engine in 5 minutes, twice in a row. One input of the security alarm."
  namespace           = local.ns
  metric_name         = "DenyDecisions"
  dimensions          = local.policy_deny_dimensions
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = var.policy_deny_threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  tags                = var.tags
}

# One state for "something security-relevant is happening". The drift alarm also notifies on its own, so a drift
# is never hidden by an open denial spike.
resource "aws_cloudwatch_composite_alarm" "security" {
  count             = length(local.security_parts) > 0 ? 1 : 0
  alarm_name        = "${var.name_prefix}-security-alert"
  alarm_description = "Security event: a spike of policy denials or drift found outside the IaC."
  alarm_rule        = join(" OR ", [for n in local.security_parts : "ALARM(${n})"])
  alarm_actions     = [var.alarm_topic_arn]
  tags              = var.tags
}

# ---- stopped reporting --------------------------------------------------------------------------------
# Off by default: with no traffic there is no data, and that is not an outage. Turn it on when the Gateway has steady
# traffic. It also catches the case in which the metrics are published with other dimensions than the dashboard reads.
resource "aws_cloudwatch_metric_alarm" "no_traffic" {
  count               = var.alarm_on_no_traffic ? 1 : 0
  alarm_name          = "${var.name_prefix}-slo-no-traffic"
  alarm_description   = "The Gateway has had no requests for ${var.no_traffic_minutes} minutes, or its metrics are not reaching CloudWatch with the Resource dimension that the SLO alarms read."
  namespace           = local.ns
  metric_name         = "Invocations"
  dimensions          = { Resource = var.gateway_arn }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = var.no_traffic_minutes / 5
  datapoints_to_alarm = var.no_traffic_minutes / 5
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [var.alarm_topic_arn]
  tags                = var.tags
}

# ---- dashboard ----------------------------------------------------------------------------------------
resource "aws_cloudwatch_dashboard" "slo" {
  dashboard_name = "${var.name_prefix}-slo"
  dashboard_body = jsonencode({
    widgets = flatten([for i, row in local.rows : [for w in row.widgets : merge(w, { y = i * 6 })]])
  })
}
