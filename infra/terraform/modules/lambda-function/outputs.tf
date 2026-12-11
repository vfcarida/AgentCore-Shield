output "arn" {
  value = aws_lambda_function.this.arn
}

output "name" {
  value = aws_lambda_function.this.function_name
}

output "role_arn" {
  value = aws_iam_role.this.arn
}

output "role_id" {
  value = aws_iam_role.this.id
}

output "log_group_arn" {
  value = aws_cloudwatch_log_group.this.arn
}
output "environment" {
  description = "Settings of the function, for tests and for callers that must show what is configured. Holds no secret."
  value       = aws_lambda_function.this.environment[0].variables
}
