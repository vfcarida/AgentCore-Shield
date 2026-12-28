output "state_machine_arn" {
  value = aws_sfn_state_machine.approval.arn
}

output "approvals_table_name" {
  value = aws_dynamodb_table.approvals.name
}

output "approvals_table_arn" {
  value = aws_dynamodb_table.approvals.arn
}

output "api_endpoint" {
  value = aws_apigatewayv2_api.approvals.api_endpoint
}

output "register_arn" {
  value = module.register.arn
}

output "callback_arn" {
  value = module.callback.arn
}

output "approval_topic_arn" {
  description = "The topic that tells approvers about a request: the one this module created, or the one you gave."
  value       = local.topic_arn
}

output "api_id" {
  value = aws_apigatewayv2_api.approvals.id
}

output "deletion_protection" {
  description = "Whether the protected table of this module has deletion protection."
  value       = aws_dynamodb_table.approvals.deletion_protection_enabled
}
