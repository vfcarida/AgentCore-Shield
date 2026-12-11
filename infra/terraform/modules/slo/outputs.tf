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

output "error_budget_pct" {
  value = local.budget_pct
}