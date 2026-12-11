output "lambda_arn" {
  description = "ARN of the tool Lambda, for the Gateway targets."
  value       = module.function.arn
}

output "function_name" {
  value = module.function.name
}

output "table_names" {
  description = "Tool tables by key."
  value       = { for k, t in aws_dynamodb_table.tool : k => t.name }
}
