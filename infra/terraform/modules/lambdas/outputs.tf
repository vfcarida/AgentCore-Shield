output "request_interceptor_arn" {
  description = "ARN of the REQUEST interceptor, for the Gateways."
  value       = aws_lambda_function.request.arn
}

output "response_interceptor_arn" {
  description = "ARN of the RESPONSE interceptor, for the Gateways."
  value       = aws_lambda_function.response.arn
}

output "function_names" {
  description = "Function names by role."
  value       = local.names
}

output "baseline_table_name" {
  value = aws_dynamodb_table.baseline.name
}

output "rate_table_name" {
  value = aws_dynamodb_table.rate.name
}

output "pins_parameter_name" {
  description = "SSM parameter with the tool definition fingerprints."
  value       = aws_ssm_parameter.pins.name
}

output "tracing" {
  description = "Whether ADOT is attached, and the layer."
  value       = { adot = local.adot, layer_arn = var.adot_layer_arn }
}
