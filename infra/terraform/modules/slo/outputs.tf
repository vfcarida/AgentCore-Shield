output "dashboard_name" {
  value = aws_cloudwatch_dashboard.slo.dashboard_name
}

output "alarm_arns" {
  description = "The alarms that notify: two burn-rate composites and the latency alarm."
  value = {
    error_burn_fast = aws_cloudwatch_composite_alarm.error_burn_fast.arn
    error_burn_slow = aws_cloudwatch_composite_alarm.error_burn_slow.arn
    latency         = aws_cloudwatch_metric_alarm.latency.arn
  }
}

output "no_traffic_alarm_arn" {
  description = "Alarm for a Gateway without requests, or null when alarm_on_no_traffic is off."
  value       = try(aws_cloudwatch_metric_alarm.no_traffic[0].arn, null)
}

output "security_alarm_arn" {
  description = "Composite security alarm (policy denials or drift), or null when neither is configured."
  value       = try(aws_cloudwatch_composite_alarm.security[0].arn, null)
}

output "error_budget_pct" {
  value = local.budget_pct
}