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
    defaults = { endpoint = "cognito-idp.us-east-1.amazonaws.com/us-east-1_Example" }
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
