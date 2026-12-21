output "request_interceptor_arn" {
  description = "ARN of the REQUEST interceptor, for the Gateways."
  value       = module.request.arn
}

output "response_interceptor_arn" {
  description = "ARN of the RESPONSE interceptor, for the Gateways."
  value       = module.response.arn
}

output "function_names" {
  description = "Function names by role."
  value       = local.names
}

output "baseline_table_name" {
  value = aws_dynamodb_table.baseline.name
}

output "baseline_table_arn" {
  value = aws_dynamodb_table.baseline.arn
}

output "rate_table_arn" {
  value = aws_dynamodb_table.rate.arn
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
  value       = { adot = var.adot_layer_arn != null, layer_arn = var.adot_layer_arn }
}

output "deletion_protection" {
  description = "Whether the protected table of this module has deletion protection."
  value       = aws_dynamodb_table.baseline.deletion_protection_enabled
}

output "tenant_claim_function_arn" {
  description = "ARN of the Cognito pre token generation trigger that adds the tenant_id claim."
  value       = module.tenant_claim.arn
}
