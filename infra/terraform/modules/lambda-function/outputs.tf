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
output "settings" {
  description = "How the function is configured, for tests and for callers that must show it. Holds no secret."
  value = {
    runtime          = aws_lambda_function.this.runtime
    architectures    = aws_lambda_function.this.architectures
    layers           = aws_lambda_function.this.layers
    tracing_mode     = aws_lambda_function.this.tracing_config[0].mode
    timeout          = aws_lambda_function.this.timeout
    memory_size      = aws_lambda_function.this.memory_size
    kms_key_arn      = aws_lambda_function.this.kms_key_arn
    log_format       = aws_lambda_function.this.logging_config[0].log_format
    source_code_hash = aws_lambda_function.this.source_code_hash
    log_group_name   = aws_cloudwatch_log_group.this.name
    log_retention    = aws_cloudwatch_log_group.this.retention_in_days
    log_kms_key_id   = aws_cloudwatch_log_group.this.kms_key_id
  }
}
