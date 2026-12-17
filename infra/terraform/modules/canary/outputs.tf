output "canary_name" {
  value = aws_synthetics_canary.gateway.name
}

output "role_arn" {
  value = aws_iam_role.canary.arn
}

output "bucket_name" {
  value = aws_s3_bucket.artifacts.id
}

output "alarm_name" {
  value = aws_cloudwatch_metric_alarm.failure.alarm_name
}

output "dashboard_name" {
  value = aws_cloudwatch_dashboard.canary.dashboard_name
}
