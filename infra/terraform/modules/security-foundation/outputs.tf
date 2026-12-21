output "data_kms_key_arn" {
  description = "ARN of the data-at-rest key."
  value       = aws_kms_key.data.arn
}

output "card_signing_kms_key_arn" {
  description = "ARN of the ES256 Agent Card signing key."
  value       = aws_kms_key.card_signing.arn
}

output "user_pool_id" {
  description = "Cognito user pool ID."
  value       = aws_cognito_user_pool.this.id
}

output "user_pool_arn" {
  description = "Cognito user pool ARN."
  value       = aws_cognito_user_pool.this.arn
}

output "issuer" {
  description = "OIDC issuer of the user pool."
  value       = "https://${aws_cognito_user_pool.this.endpoint}"
}

output "discovery_url" {
  description = "OIDC discovery URL for the AgentCore JWT authorizers."
  value       = "https://${aws_cognito_user_pool.this.endpoint}/.well-known/openid-configuration"
}

output "hosted_ui_domain" {
  description = "Hosted UI base URL (COGNITO_DOMAIN for the Playground)."
  value       = "https://${aws_cognito_user_pool_domain.this.domain}.auth.${local.region}.amazoncognito.com"
}

output "web_client_id" {
  description = "Public app client ID (COGNITO_CLIENT_ID for the Playground). Not a secret."
  value       = aws_cognito_user_pool_client.web.id
}

output "anomaly_monitor_arn" {
  description = "Cost anomaly monitor ARN."
  value       = local.anomaly_monitor_arn
}

output "alerts_topic_arn" {
  description = "SNS topic for operational alerts (interceptor ALERT_TOPIC_ARN, drift detection, CloudWatch alarms)."
  value       = aws_sns_topic.alerts.arn
}

output "approver_group_name" {
  description = "Cognito group of the people who may decide human approvals."
  value       = aws_cognito_user_group.approvers.name
}

output "cognito_deletion_protection" {
  description = "ACTIVE or INACTIVE."
  value       = aws_cognito_user_pool.this.deletion_protection
}

output "kms_deletion_window_days" {
  description = "Deletion window of the data and card-signing keys."
  value       = aws_kms_key.data.deletion_window_in_days
}

output "policy_change_rule_arn" {
  description = "ARN of the EventBridge rule that alerts on Gateway and policy changes, or null."
  value       = var.alert_on_policy_changes ? aws_cloudwatch_event_rule.policy_changes[0].arn : null
}
