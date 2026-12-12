# Offline tests with mock providers: `terraform test` in this directory.
mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_resource "aws_cloudwatch_composite_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-slo-composite" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-slo-metric" }
  }
}

variables {
  name_prefix     = "shield"
  gateway_arn     = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-mcp-abc123"
  alarm_topic_arn = "arn:aws:sns:us-east-1:111122223333:shield-alerts"
  function_names  = ["shield-request-pipeline", "shield-response-pii-scrubber"]
}

run "the_error_budget_and_burn_thresholds_follow_the_target" {
  command = apply
  assert {
    condition     = output.error_budget_pct == 0.1
    error_message = "99.9 percent leaves a 0.1 percent error budget."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.error_burn["fast-long"].threshold == 1.44 && aws_cloudwatch_metric_alarm.error_burn["slow-long"].threshold == 0.6
    error_message = "Fast burn is 14.4 times the budget (1.44 percent); slow burn is 6 times (0.6 percent)."
  }
}

run "each_burn_alarm_has_a_long_and_a_short_window_and_a_composite_that_needs_both" {
  command = apply
  assert {
    condition = (
      one([for q in aws_cloudwatch_metric_alarm.error_burn["fast-long"].metric_query : q.metric[0].period if q.id == "errors"]) == 3600 &&
      one([for q in aws_cloudwatch_metric_alarm.error_burn["fast-short"].metric_query : q.metric[0].period if q.id == "errors"]) == 300 &&
      one([for q in aws_cloudwatch_metric_alarm.error_burn["slow-long"].metric_query : q.metric[0].period if q.id == "errors"]) == 21600 &&
      one([for q in aws_cloudwatch_metric_alarm.error_burn["slow-short"].metric_query : q.metric[0].period if q.id == "errors"]) == 1800
    )
    error_message = "Windows are 1 hour and 5 minutes (fast), 6 hours and 30 minutes (slow)."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_composite_alarm.error_burn_fast.alarm_rule, " AND ") && strcontains(aws_cloudwatch_composite_alarm.error_burn_fast.alarm_rule, "fast-long") && strcontains(aws_cloudwatch_composite_alarm.error_burn_fast.alarm_rule, "fast-short") && !strcontains(aws_cloudwatch_composite_alarm.error_burn_fast.alarm_rule, " OR ")
    error_message = "The fast alarm fires only when both windows burn."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_composite_alarm.error_burn_slow.alarm_rule, " AND ") && strcontains(aws_cloudwatch_composite_alarm.error_burn_slow.alarm_rule, "slow-long") && strcontains(aws_cloudwatch_composite_alarm.error_burn_slow.alarm_rule, "slow-short")
    error_message = "The slow alarm fires only when both windows burn."
  }
}

run "the_error_rate_counts_system_errors_only_and_no_traffic_is_not_an_outage" {
  command = apply
  assert {
    condition = alltrue([
      for a in values(aws_cloudwatch_metric_alarm.error_burn) :
      one([for q in a.metric_query : q.metric[0].metric_name if q.id == "errors"]) == "SystemErrors" &&
      one([for q in a.metric_query : q.metric[0].metric_name if q.id == "requests"]) == "Invocations" &&
      one([for q in a.metric_query : q.expression if q.id == "rate"]) == "100 * errors / requests" &&
      a.treat_missing_data == "notBreaching" &&
      (a.alarm_actions == null ? true : length(a.alarm_actions) == 0)
    ])
    error_message = "4xx and policy denials do not spend the budget; the window alarms have no actions of their own."
  }
}

run "only_the_composites_and_the_latency_alarm_notify" {
  command = apply
  assert {
    condition     = aws_cloudwatch_composite_alarm.error_burn_fast.alarm_actions == toset([var.alarm_topic_arn]) && aws_cloudwatch_composite_alarm.error_burn_slow.alarm_actions == toset([var.alarm_topic_arn]) && aws_cloudwatch_metric_alarm.latency.alarm_actions == toset([var.alarm_topic_arn])
    error_message = "Three notifying alarms, all to the alerts topic."
  }
  assert {
    condition     = startswith(aws_cloudwatch_composite_alarm.error_burn_fast.alarm_name, "shield-") && startswith(aws_cloudwatch_metric_alarm.latency.alarm_name, "shield-slo-")
    error_message = "Alarm names start with the prefix, which the alerts topic policy allows."
  }
}

run "latency_alarm_needs_a_sustained_p99_breach_of_the_target" {
  command = apply
  assert {
    condition     = aws_cloudwatch_metric_alarm.latency.extended_statistic == "p99" && aws_cloudwatch_metric_alarm.latency.metric_name == "Duration" && aws_cloudwatch_metric_alarm.latency.threshold == 1000 && aws_cloudwatch_metric_alarm.latency.evaluation_periods == 3 && aws_cloudwatch_metric_alarm.latency.datapoints_to_alarm == 3
    error_message = "p99 of Duration above 1000 ms for three 5-minute periods."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.latency.dimensions["Resource"] == var.gateway_arn && aws_cloudwatch_metric_alarm.latency.namespace == "AWS/Bedrock-AgentCore"
    error_message = "The alarm reads the AgentCore Gateway metric of this Gateway."
  }
}

run "dashboard_shows_the_slos_with_their_targets_and_the_functions" {
  command = apply
  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.slo.dashboard_body).widgets) == 12
    error_message = "Availability, error rate, duration, time split, functions (2), Runtime, Memory, Policy (2), traffic and alarms."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "\"value\":99.9") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "\"value\":1000") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "\"value\":0.1")
    error_message = "The targets are drawn on the graphs."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "shield-request-pipeline") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "AWS/Bedrock-AgentCore") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "TargetExecutionTime")
    error_message = "Gateway metrics and the functions are on the dashboard."
  }
  assert {
    condition     = !strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "[\"AgentCore") && !strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "AWS/States")
    error_message = "No invented custom metric, and no approval widgets without include_hitl."
  }
}

run "approval_widgets_appear_only_when_asked" {
  command = apply
  variables {
    include_hitl      = true
    state_machine_arn = "arn:aws:states:us-east-1:111122223333:stateMachine:shield-high-value-disbursement-hitl"
    approval_api_id   = "abc123"
  }
  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.slo.dashboard_body).widgets) == 14 && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "ExecutionsFailed") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "abc123")
    error_message = "Two more widgets: the state machine and the approval API."
  }
}

run "without_functions_the_function_widgets_are_left_out" {
  command = apply
  variables {
    function_names = []
  }
  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.slo.dashboard_body).widgets) == 10
    error_message = "No empty widgets."
  }
}

run "a_different_target_moves_the_thresholds" {
  command = apply
  variables {
    availability_target_pct = 99.5
  }
  assert {
    condition     = abs(aws_cloudwatch_metric_alarm.error_burn["fast-long"].threshold - 7.2) < 0.0001
    error_message = "A 0.5 percent budget gives a 7.2 percent fast burn threshold."
  }
}

run "rejects_a_target_of_100_percent_or_less_than_90" {
  command = plan
  variables {
    availability_target_pct = 100
  }
  expect_failures = [var.availability_target_pct]
}

run "rejects_a_non_positive_latency_target" {
  command = plan
  variables {
    latency_slo_ms = 0
  }
  expect_failures = [var.latency_slo_ms]
}

run "security_alarm_is_absent_without_inputs" {
  command = apply
  assert {
    condition     = length(aws_cloudwatch_composite_alarm.security) == 0 && length(aws_cloudwatch_metric_alarm.policy_deny) == 0 && output.security_alarm_arn == null
    error_message = "Nothing to join, nothing created."
  }
}

run "security_alarm_joins_policy_denials_and_drift_with_or" {
  command = apply
  variables {
    include_policy   = true
    policy_engine_id = "shield_policies-abcde12345"
    drift_alarm_name = "shield-drift-detected"
  }
  assert {
    condition     = aws_cloudwatch_composite_alarm.security[0].alarm_rule == "ALARM(shield-security-policy-denies) OR ALARM(shield-drift-detected)" && aws_cloudwatch_composite_alarm.security[0].alarm_actions == toset([var.alarm_topic_arn])
    error_message = "Either signal puts the security alarm in ALARM, and it notifies the alerts topic."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.policy_deny[0].namespace == "AWS/Bedrock-AgentCore" && aws_cloudwatch_metric_alarm.policy_deny[0].metric_name == "DenyDecisions" && aws_cloudwatch_metric_alarm.policy_deny[0].dimensions == tomap({ OperationName = "AuthorizeAction", PolicyEngine = "shield_policies-abcde12345" })
    error_message = "It reads DenyDecisions of this policy engine."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.policy_deny[0].threshold == 10 && aws_cloudwatch_metric_alarm.policy_deny[0].evaluation_periods == 2 && aws_cloudwatch_metric_alarm.policy_deny[0].datapoints_to_alarm == 2 && aws_cloudwatch_metric_alarm.policy_deny[0].treat_missing_data == "notBreaching" && aws_cloudwatch_metric_alarm.policy_deny[0].statistic == "Sum" && length(coalesce(aws_cloudwatch_metric_alarm.policy_deny[0].alarm_actions, [])) == 0
    error_message = "More than 10 denials in 5 minutes, twice in a row; the input alarm has no action of its own."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-slo-composite") && length(jsondecode(aws_cloudwatch_dashboard.slo.dashboard_body).widgets) == 12
    error_message = "The alarm widget lists the security alarm and no widget is added."
  }
}

run "dimensions_can_be_overridden_when_the_account_publishes_another_combination" {
  command = apply
  variables {
    include_policy         = true
    policy_engine_id       = "shield_policies-abcde12345"
    policy_deny_dimensions = { PolicyEngine = "shield_policies-abcde12345" }
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.policy_deny[0].dimensions == tomap({ PolicyEngine = "shield_policies-abcde12345" })
    error_message = "The override replaces the default combination."
  }
}

run "the_security_alarm_can_rest_on_drift_alone" {
  command = apply
  variables {
    drift_alarm_name = "shield-drift-detected"
  }
  assert {
    condition     = aws_cloudwatch_composite_alarm.security[0].alarm_rule == "ALARM(shield-drift-detected)" && length(aws_cloudwatch_metric_alarm.policy_deny) == 0
    error_message = "With no policy engine the rule is the drift alarm alone."
  }
}

run "rejects_a_non_positive_deny_threshold" {
  command = plan
  variables {
    policy_deny_threshold = 0
  }
  expect_failures = [var.policy_deny_threshold]
}

run "the_agentcore_layers_are_searched_by_name_and_prefix_not_by_dimension_set" {
  command = apply
  assert {
    condition     = length([for w in jsondecode(aws_cloudwatch_dashboard.slo.dashboard_body).widgets : w if strcontains(w.properties.title, "AgentCore Runtime") || strcontains(w.properties.title, "AgentCore Memory") || strcontains(w.properties.title, "Policy engine")]) == 4
    error_message = "Runtime, Memory and two Policy widgets."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "SEARCH(' Namespace=\\\"AWS/Bedrock-AgentCore\\\" runtime shield MetricName=\\\"Latency\\\" ', 'p99', 300)") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "SEARCH(' Namespace=\\\"AWS/Bedrock-AgentCore\\\" memory shield MetricName=\\\"Errors\\\" ', 'Sum', 300)") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "MetricName=\\\"DenyDecisions\\\"") && strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "MetricName=\\\"GuardrailLatency\\\"")
    error_message = "Each widget searches the namespace by metric name and the stack prefix, and needs no dimension names."
  }
  assert {
    condition     = alltrue([for e in regexall("SEARCH\\(' [^']*'", aws_cloudwatch_dashboard.slo.dashboard_body) : length(e) < 200])
    error_message = "Each search stays well under the 1024 character limit."
  }
}

run "the_layer_widgets_can_be_left_out" {
  command = apply
  variables {
    include_agentcore_layers = false
  }
  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.slo.dashboard_body).widgets) == 8 && !strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "SEARCH(")
    error_message = "Without the layers the dashboard is the 8 widgets of before."
  }
}

run "rows_have_their_own_y_so_a_row_left_out_leaves_no_gap" {
  command = apply
  variables {
    function_names = []
  }
  assert {
    condition     = join(",", sort(distinct([for w in jsondecode(aws_cloudwatch_dashboard.slo.dashboard_body).widgets : format("%02d", w.y)]))) == "00,06,12,18,24"
    error_message = "Five rows of widgets, each 6 high, one after the other."
  }
}

run "the_no_traffic_alarm_is_off_by_default_and_breaches_on_missing_data_when_on" {
  command = apply
  assert {
    condition     = length(aws_cloudwatch_metric_alarm.no_traffic) == 0 && output.no_traffic_alarm_arn == null
    error_message = "A quiet Gateway is not an outage."
  }
}

run "the_no_traffic_alarm_watches_the_gateway_for_the_given_time" {
  command = apply
  variables {
    alarm_on_no_traffic = true
    no_traffic_minutes  = 30
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.no_traffic[0].evaluation_periods == 6 && aws_cloudwatch_metric_alarm.no_traffic[0].datapoints_to_alarm == 6 && aws_cloudwatch_metric_alarm.no_traffic[0].threshold == 1 && aws_cloudwatch_metric_alarm.no_traffic[0].comparison_operator == "LessThanThreshold" && aws_cloudwatch_metric_alarm.no_traffic[0].treat_missing_data == "breaching"
    error_message = "Six 5-minute periods with fewer than one request, and missing data counts as no request."
  }
  assert {
    condition     = aws_cloudwatch_metric_alarm.no_traffic[0].dimensions["Resource"] == var.gateway_arn && aws_cloudwatch_metric_alarm.no_traffic[0].alarm_actions == toset([var.alarm_topic_arn])
    error_message = "It reads the Invocations of this Gateway and notifies the alerts topic."
  }
  assert {
    condition     = strcontains(aws_cloudwatch_dashboard.slo.dashboard_body, "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-slo-metric")
    error_message = "The alarm widget lists it."
  }
}

run "rejects_a_no_traffic_time_that_is_not_a_multiple_of_five" {
  command = plan
  variables {
    no_traffic_minutes = 7
  }
  expect_failures = [var.no_traffic_minutes]
}