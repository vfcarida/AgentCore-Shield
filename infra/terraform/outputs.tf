# Values for the agents and the Playground BFF (frontend/.env.example). None of them is a secret.

output "playground_env" {
  description = "Non-secret Playground BFF settings."
  value = {
    COGNITO_DOMAIN          = module.security_foundation.hosted_ui_domain
    COGNITO_CLIENT_ID       = module.security_foundation.web_client_id
    COGNITO_ISSUER          = module.security_foundation.issuer
    AGENTCORE_REGION        = var.region
    SHIELD_BLUE_RUNTIME_ARN = try(module.runtime_v2.runtime_arns["supervisor"], null)
    SHIELD_RED_RUNTIME_ARN  = try(module.runtime_v2.runtime_arns["supervisor-red"], null)
  }
}

output "mcp_gateway_url" {
  description = "MCP Gateway URL for the agents."
  value       = module.gateway_policy.mcp_gateway_url
}

output "http_gateway_url" {
  description = "HTTP Gateway URL (Runtime targets, Memory connector)."
  value       = module.gateway_policy.http_gateway_url
}

output "policy_names" {
  description = "Control-library policies loaded into the policy engine."
  value       = module.gateway_policy.policy_names
}

output "runtime_arns" {
  description = "Runtime ARNs by key."
  value       = module.runtime_v2.runtime_arns
}

output "memory_id" {
  description = "AgentCore Memory ID."
  value       = module.memory_s3vectors.memory_id
}

output "vector_index_arn" {
  description = "S3 Vectors index ARN."
  value       = module.memory_s3vectors.vector_index_arn
}

output "guardrail" {
  description = "Guardrail ARN and pinned version."
  value = {
    arn     = module.guardrails_ar.guardrail_arn
    version = module.guardrails_ar.guardrail_version
  }
}

output "registry_id" {
  description = "Agent Registry ID."
  value       = module.registry_obs.registry_id
}

output "obo_credential_provider" {
  description = "OBO credential provider name, or null."
  value       = try(module.identity_obo[0].oauth2_credential_provider_name, null)
}

output "alerts_topic_arn" {
  description = "SNS topic for operational alerts. Set it as ALERT_TOPIC_ARN on the interceptors and as DRIFT_ALERT_TOPIC_ARN for the drift workflow."
  value       = module.security_foundation.alerts_topic_arn
}

output "interceptor_lambdas" {
  description = "Names of the interceptor Lambdas and whether ADOT is attached, or null when they are not created here."
  value       = var.create_lambdas ? { names = module.lambdas[0].function_names, tracing = module.lambdas[0].tracing } : null
}
