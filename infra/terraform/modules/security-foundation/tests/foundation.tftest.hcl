# Offline tests with mock providers: `terraform test` in this directory.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
  mock_resource "aws_cognito_user_pool" {
    defaults = { id = "us-east-1_Example", endpoint = "cognito-idp.us-east-1.amazonaws.com/us-east-1_Example", arn = "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_Example" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:111122223333:shield-alerts" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-x" }
  }
  mock_resource "aws_ce_anomaly_monitor" {
    defaults = { arn = "arn:aws:ce::111122223333:anomalymonitor/11111111-2222-3333-4444-555555555555" }
  }
}

variables {
  name_prefix           = "shield"
  cognito_domain_prefix = "shield-demo-auth"
  callback_urls         = ["https://playground.example.com/api/auth/callback"]
  alert_emails          = ["finops@example.com"]
}

run "public_pkce_client_and_keys" {
  command = apply

  assert {
    condition     = aws_cognito_user_pool_client.web.generate_secret == false && tolist(aws_cognito_user_pool_client.web.allowed_oauth_flows) == tolist(["code"])
    error_message = "The Playground client is public and uses the authorization code flow (PKCE)."
  }
  assert {
    condition     = contains(aws_cognito_user_pool_client.web.allowed_oauth_scopes, "agentcore-shield/finance:refund")
    error_message = "Custom scopes carry the text the Cedar policies match."
  }
  assert {
    condition     = aws_cognito_user_pool.this.admin_create_user_config[0].allow_admin_create_user_only
    error_message = "There is no public sign-up."
  }
  assert {
    condition     = aws_kms_key.data.enable_key_rotation && aws_kms_key.card_signing.customer_master_key_spec == "ECC_NIST_P256" && aws_kms_key.card_signing.key_usage == "SIGN_VERIFY"
    error_message = "The data key rotates; the card key is ES256 (P-256, sign/verify)."
  }
  assert {
    condition     = output.discovery_url == "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example/.well-known/openid-configuration"
    error_message = "The discovery URL feeds the AgentCore JWT authorizers."
  }
  assert {
    condition     = tolist(aws_budgets_budget.monthly.cost_filter)[0].values[0] == "user:project$agentcore-shield"
    error_message = "The budget is scoped to the project cost allocation tag."
  }
  assert {
    condition     = length(aws_ce_anomaly_subscription.alerts) == 1
    error_message = "Anomaly alerts go to the alert emails."
  }
}

run "rejects_http_callbacks" {
  command = plan

  variables {
    callback_urls = ["http://localhost:3000/api/auth/callback"]
  }

  expect_failures = [var.callback_urls]
}
run "keys_have_a_deletion_window_and_the_data_key_rotates_yearly" {
  command = apply
  assert {
    condition     = aws_kms_key.data.rotation_period_in_days == 365 && aws_kms_key.data.deletion_window_in_days >= 7 && aws_kms_key.card_signing.deletion_window_in_days >= 7
    error_message = "Both keys keep a deletion window, and the symmetric key rotates every 365 days."
  }
  assert {
    condition     = !coalesce(aws_kms_key.card_signing.enable_key_rotation, false)
    error_message = "The ES256 signing key is asymmetric. KMS does not rotate asymmetric keys, so rotation stays off and a new key id (kid) is the rotation path."
  }
  assert {
    condition     = aws_kms_key.data.tags == var.tags && aws_kms_key.card_signing.tags == var.tags
    error_message = "Both keys carry the tags passed to the module."
  }
}
run "the_resource_server_defines_every_role_scope_the_policies_check" {
  command = apply
  assert {
    condition = alltrue([for s in ["triage:read", "policy-audit:review", "memory-forensics:read", "memory-forensics:write", "finance:refund", "finance:disburse", "hitl:approve"] :
    contains(keys(var.oauth_scopes), s)])
    error_message = "The role scopes that the Cedar permits match on must exist in the resource server."
  }
  assert {
    condition     = !contains(keys(var.oauth_scopes), "public-issue:read") && !contains(keys(var.oauth_scopes), "private-repo:write") && !contains(keys(var.oauth_scopes), "customer-db:read")
    error_message = "The three demo scopes (finding F2) are not issued until someone grants them on purpose."
  }
}
run "the_demo_scopes_are_issued_only_when_asked_for" {
  command = apply
  assert {
    condition     = alltrue([for s in ["public-issue:read", "private-repo:write", "customer-db:read"] : !contains(aws_cognito_user_pool_client.web.allowed_oauth_scopes, "agentcore-shield/${s}")])
    error_message = "By default the client cannot ask for the demo scopes."
  }
  assert {
    condition     = contains(aws_cognito_user_pool_client.web.allowed_oauth_scopes, "agentcore-shield/finance:refund")
    error_message = "The role scopes are still there."
  }
}
run "turning_the_demo_scopes_on_adds_exactly_those_three" {
  command = apply
  variables {
    enable_demo_scopes = true
  }
  assert {
    condition     = alltrue([for s in ["public-issue:read", "private-repo:write", "customer-db:read"] : contains(aws_cognito_user_pool_client.web.allowed_oauth_scopes, "agentcore-shield/${s}")])
    error_message = "The client can ask for the three demo scopes."
  }
  assert {
    condition     = length(aws_cognito_user_pool_client.web.allowed_oauth_scopes) == length(var.oauth_scopes) + 3 + 2
    error_message = "Nothing else is added: the role scopes, the three demo scopes, openid and email."
  }
  assert {
    condition     = toset([for s in aws_cognito_resource_server.shield.scope : s.scope_name]) == toset(concat(keys(var.oauth_scopes), ["public-issue:read", "private-repo:write", "customer-db:read"]))
    error_message = "The resource server defines them too."
  }
}
run "the_approver_group_exists_for_the_approval_api" {
  command = apply
  assert {
    condition     = aws_cognito_user_group.approvers.name == "approvers" && output.approver_group_name == "approvers"
    error_message = "The approval API checks this group besides the scope hitl:approve."
  }
}
run "rejects_a_group_name_with_white_space" {
  command = plan
  variables {
    approver_group_name = "two words"
  }
  expect_failures = [var.approver_group_name]
}
run "user_pool_password_policy_and_mfa" {
  command = apply
  assert {
    condition = (
      aws_cognito_user_pool.this.password_policy[0].minimum_length >= 14 &&
      aws_cognito_user_pool.this.password_policy[0].require_lowercase &&
      aws_cognito_user_pool.this.password_policy[0].require_uppercase &&
      aws_cognito_user_pool.this.password_policy[0].require_numbers &&
      aws_cognito_user_pool.this.password_policy[0].require_symbols
    )
    error_message = "Passwords need at least 14 characters from four classes."
  }
  assert {
    condition     = aws_cognito_user_pool.this.software_token_mfa_configuration[0].enabled
    error_message = "TOTP MFA is available to users."
  }
}
run "mfa_is_required_by_default" {
  command = apply
  assert {
    condition     = aws_cognito_user_pool.this.mfa_configuration == "ON" && aws_cognito_user_pool.this.software_token_mfa_configuration[0].enabled
    error_message = "Every user signs in with a TOTP authenticator."
  }
}
run "mfa_can_be_left_optional" {
  command = apply
  variables {
    mfa_configuration = "OPTIONAL"
  }
  assert {
    condition     = aws_cognito_user_pool.this.mfa_configuration == "OPTIONAL"
    error_message = "OPTIONAL is a choice of the adopter."
  }
}
run "mfa_cannot_be_turned_off" {
  command = plan
  variables {
    mfa_configuration = "OFF"
  }
  expect_failures = [var.mfa_configuration]
}
run "alerts_topic_is_encrypted_and_subscribed" {
  command = apply
  assert {
    condition     = aws_sns_topic.alerts.kms_master_key_id == aws_kms_key.data.arn
    error_message = "The alerts topic is encrypted with the project data key."
  }
  assert {
    condition     = toset(keys(aws_sns_topic_subscription.alerts_email)) == toset(var.alert_emails) && alltrue([for s in values(aws_sns_topic_subscription.alerts_email) : s.protocol == "email"])
    error_message = "Each alert email gets one email subscription."
  }
  assert {
    condition     = output.alerts_topic_arn == aws_sns_topic.alerts.arn
    error_message = "The topic ARN is an output for the interceptors and the drift workflow."
  }
}
run "drift_alarms_report_drift_and_silence" {
  command = apply
  assert {
    condition = (
      aws_cloudwatch_metric_alarm.drift_detected.namespace == "AgentCoreShield/Drift" &&
      aws_cloudwatch_metric_alarm.drift_detected.metric_name == "DriftDetected" &&
      aws_cloudwatch_metric_alarm.drift_detected.statistic == "Maximum" &&
      aws_cloudwatch_metric_alarm.drift_detected.threshold == 1 &&
      aws_cloudwatch_metric_alarm.drift_detected.comparison_operator == "GreaterThanOrEqualToThreshold" &&
      aws_cloudwatch_metric_alarm.drift_detected.treat_missing_data == "notBreaching"
    )
    error_message = "One run that finds drift raises the drift alarm; a missing point on its own does not."
  }
  assert {
    condition = (
      aws_cloudwatch_metric_alarm.drift_check_missing.statistic == "SampleCount" &&
      aws_cloudwatch_metric_alarm.drift_check_missing.comparison_operator == "LessThanThreshold" &&
      aws_cloudwatch_metric_alarm.drift_check_missing.evaluation_periods == 2 &&
      aws_cloudwatch_metric_alarm.drift_check_missing.treat_missing_data == "breaching"
    )
    error_message = "Two days without a report raise the missing-check alarm: a skipped run is not a pass."
  }
  assert {
    condition     = contains(aws_cloudwatch_metric_alarm.drift_detected.alarm_actions, aws_sns_topic.alerts.arn) && contains(aws_cloudwatch_metric_alarm.drift_check_missing.alarm_actions, aws_sns_topic.alerts.arn)
    error_message = "Both alarms notify the alerts topic."
  }
}
run "drift_dashboard_plots_the_metric_the_workflow_publishes" {
  command = apply
  assert {
    condition     = length(jsondecode(aws_cloudwatch_dashboard.drift.dashboard_body).widgets) == 3
    error_message = "The dashboard has the drift series, the report count and the alarm widget."
  }
  assert {
    condition     = alltrue([for w in slice(jsondecode(aws_cloudwatch_dashboard.drift.dashboard_body).widgets, 0, 2) : w.properties.metrics[0][0] == "AgentCoreShield/Drift" && w.properties.metrics[0][1] == "DriftDetected"])
    error_message = "Both metric widgets use the namespace and metric name that the drift workflow publishes."
  }
}

run "policy_changes_reach_the_alerts_topic" {
  command = apply
  assert {
    condition     = jsondecode(aws_cloudwatch_event_rule.policy_changes[0].event_pattern).detail.eventSource == ["bedrock-agentcore.amazonaws.com"]
    error_message = "The rule matches AgentCore control-plane calls."
  }
  assert {
    condition     = contains(jsondecode(aws_cloudwatch_event_rule.policy_changes[0].event_pattern).detail.eventName, "UpdateGateway")
    error_message = "UpdateGateway, which can switch the engine to LOG_ONLY, raises an alert."
  }
  assert {
    condition     = aws_cloudwatch_event_target.policy_changes[0].arn == aws_sns_topic.alerts.arn
    error_message = "The alert goes to the alerts topic."
  }
  assert {
    condition     = length([for s in data.aws_iam_policy_document.alerts_topic.statement : s if s.sid == "PolicyChangeRulePublishes"]) == 1
    error_message = "EventBridge may publish to the topic, from this rule only."
  }
}

run "policy_change_alerts_can_be_turned_off" {
  command = plan
  variables {
    alert_on_policy_changes = false
  }
  assert {
    condition     = length(aws_cloudwatch_event_rule.policy_changes) == 0
    error_message = "No rule when the alert is off."
  }
}

run "the_tenant_attribute_is_read_only_for_users_and_there_is_no_trigger_by_default" {
  command = apply
  assert {
    condition     = aws_cognito_user_pool.this.user_pool_tier == "ESSENTIALS" && length(aws_cognito_user_pool.this.lambda_config) == 0 && length(aws_lambda_permission.tenant_claim) == 0
    error_message = "Without a trigger the pool has no lambda_config (Essentials tier, for the V2_0 event, either way)."
  }
  assert {
    condition     = anytrue([for a in aws_cognito_user_pool.this.schema : a.name == "tenant_id" && a.attribute_data_type == "String" && a.mutable])
    error_message = "The pool has the custom tenant_id attribute."
  }
  assert {
    condition     = toset(aws_cognito_user_pool_client.web.write_attributes) == toset(["email", "name"])
    error_message = "The app client cannot write custom:tenant_id, so a user cannot choose a tenant."
  }
}

run "attaches_the_tenant_claim_trigger_and_lets_only_the_pool_invoke_it" {
  command = apply
  variables {
    tenant_claim_trigger_enabled = true
    tenant_claim_lambda_arn      = "arn:aws:lambda:us-east-1:111122223333:function:shield-tenant-claim"
  }
  assert {
    condition     = aws_cognito_user_pool.this.lambda_config[0].pre_token_generation_config[0].lambda_version == "V2_0" && aws_cognito_user_pool.this.lambda_config[0].pre_token_generation_config[0].lambda_arn == "arn:aws:lambda:us-east-1:111122223333:function:shield-tenant-claim"
    error_message = "The trigger is the V2_0 pre token generation event, which can change the access token."
  }
  assert {
    condition     = aws_lambda_permission.tenant_claim[0].principal == "cognito-idp.amazonaws.com" && aws_lambda_permission.tenant_claim[0].source_arn == aws_cognito_user_pool.this.arn
    error_message = "Only this user pool may invoke the trigger."
  }
}

run "the_trigger_needs_a_function_arn" {
  command = plan
  variables {
    tenant_claim_lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-tenant-claim:1"
  }
  expect_failures = [var.tenant_claim_lambda_arn]
}
