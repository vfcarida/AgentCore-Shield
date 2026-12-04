output "policy_id" {
  description = "SCP ID."
  value       = aws_organizations_policy.mcp_governance.id
}

output "policy_arn" {
  description = "SCP ARN."
  value       = aws_organizations_policy.mcp_governance.arn
}
