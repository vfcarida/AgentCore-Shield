output "function_arn" {
  value = module.erase.arn
}

output "function_name" {
  value = module.erase.name
}

output "audit_table_name" {
  value = aws_dynamodb_table.audit.name
}

output "audit_table_arn" {
  value = aws_dynamodb_table.audit.arn
}

output "invoke_policy_json" {
  description = "IAM policy that lets a role start an erasure request and nothing else."
  value       = data.aws_iam_policy_document.invoke.json
}

output "deletion_protection" {
  description = "Whether the protected table of this module has deletion protection."
  value       = aws_dynamodb_table.audit.deletion_protection_enabled
}
