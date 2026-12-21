output "policy_id" {
  description = "SCP ID."
  value       = aws_organizations_policy.mcp_governance.id
}

output "policy_arn" {
  description = "SCP ARN."
  value       = aws_organizations_policy.mcp_governance.arn
}

output "policy_mode_guard_arn" {
  description = "ARN of the policy-mode guard SCP, or null."
  value       = var.policy_admin_principal_arn == null ? null : aws_organizations_policy.policy_mode_guard[0].arn
}
