output "oauth2_credential_provider_arn" {
  description = "OBO credential provider ARN (for the runtimes' GetResourceOauth2Token permission)."
  value       = aws_bedrockagentcore_oauth2_credential_provider.obo.credential_provider_arn
}

output "oauth2_credential_provider_name" {
  description = "OBO credential provider name (the SDK's provider setting)."
  value       = aws_bedrockagentcore_oauth2_credential_provider.obo.name
}

output "oauth2_callback_url" {
  description = "Callback URL to register with the downstream authorization server."
  value       = aws_bedrockagentcore_oauth2_credential_provider.obo.callback_url
}

output "oauth2_secret_arns" {
  description = "Secrets the runtimes must read for the OBO flow (the service-managed secret in write_only mode, the external secret otherwise)."
  value = compact(concat(
    [for s in aws_bedrockagentcore_oauth2_credential_provider.obo.client_secret_arn : s.secret_arn],
    var.credentials_mode == "external" ? [var.client_credentials_secret_arn] : [],
  ))
}

output "workload_identity_arns" {
  description = "Workload identity ARNs by key."
  value       = { for k, w in aws_bedrockagentcore_workload_identity.this : k => w.workload_identity_arn }
}
