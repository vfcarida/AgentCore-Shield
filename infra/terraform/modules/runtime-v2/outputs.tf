output "runtime_arns" {
  description = "Runtime ARNs by key."
  value       = { for k, r in aws_bedrockagentcore_agent_runtime.this : k => r.agent_runtime_arn }
}

output "runtime_role_arns" {
  description = "Runtime execution role ARNs by key."
  value       = { for k, r in aws_iam_role.runtime : k => r.arn }
}

output "workload_identity_arns" {
  description = "Workload identities the service created for each runtime."
  value       = { for k, r in aws_bedrockagentcore_agent_runtime.this : k => try(r.workload_identity_details[0].workload_identity_arn, null) }
}

output "vended_log_groups" {
  description = "Vended log group names by source."
  value       = { for k, g in aws_cloudwatch_log_group.vended : k => g.name }
}

output "guardrail_granted" {
  description = "True when the runtime roles may call bedrock:ApplyGuardrail (guardrail_arn is set)."
  value       = var.guardrail_arn != null
}
