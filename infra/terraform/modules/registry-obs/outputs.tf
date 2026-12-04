output "registry_arn" {
  description = "Agent Registry ARN."
  value       = awscc_agentregistry_registry.this.registry_arn
}

output "registry_id" {
  description = "Agent Registry ID (REGISTRY_ID for the publisher)."
  value       = awscc_agentregistry_registry.this.registry_id
}

output "persona_role_arns" {
  description = "Persona role ARNs by persona."
  value       = { for k, r in aws_iam_role.persona : k => r.arn }
}

output "publisher_rule_arn" {
  description = "EventBridge rule ARN of the publisher schedule, or null."
  value       = try(aws_cloudwatch_event_rule.publisher[0].arn, null)
}
