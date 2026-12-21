output "policy_engine_arn" {
  description = "Policy engine ARN."
  value       = aws_bedrockagentcore_policy_engine.this.policy_engine_arn
}

output "mcp_gateway_arn" {
  description = "MCP Gateway ARN (the <<gateway_arn>> of the policy artifacts)."
  value       = aws_bedrockagentcore_gateway.mcp.gateway_arn
}

output "mcp_gateway_url" {
  description = "MCP Gateway URL for the agents."
  value       = aws_bedrockagentcore_gateway.mcp.gateway_url
}

output "mcp_gateway_role_arn" {
  description = "MCP Gateway execution role ARN."
  value       = aws_iam_role.mcp_gateway.arn
}

output "http_gateway_arn" {
  description = "HTTP Gateway ARN (hosts the Memory connector), or null."
  value       = try(aws_bedrockagentcore_gateway.http[0].gateway_arn, null)
}

output "http_gateway_url" {
  description = "HTTP Gateway URL, or null."
  value       = try(aws_bedrockagentcore_gateway.http[0].gateway_url, null)
}

output "http_gateway_role_arn" {
  description = "HTTP Gateway execution role ARN, or null."
  value       = try(aws_iam_role.http_gateway[0].arn, null)
}

output "policy_names" {
  description = "Policies by definition target."
  value = {
    "definition.cedar"  = sort(keys(aws_bedrockagentcore_policy.cedar))
    "definition.policy" = sort(keys(awscc_bedrockagentcore_policy.policy))
  }
}

output "target_names" {
  description = "Gateway targets by Gateway."
  value = {
    mcp  = concat(sort(keys(aws_bedrockagentcore_gateway_target.lambda)), [for t in aws_bedrockagentcore_gateway_target.hitl : t.name])
    http = sort(keys(aws_bedrockagentcore_gateway_target.runtime))
  }
}

output "force_destroy" {
  description = "Whether destroy empties the bucket of this module first."
  value       = aws_s3_bucket.tool_schemas.force_destroy
}
