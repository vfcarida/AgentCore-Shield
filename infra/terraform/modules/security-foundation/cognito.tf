# Cognito user pool for the Playground (Hosted UI, Authorization Code + PKCE, public client)
# and the JWT authorizers of the Gateways and Runtimes.

resource "aws_cognito_user_pool" "this" {
  name                     = "${var.name_prefix}-users"
  deletion_protection      = var.cognito_deletion_protection ? "ACTIVE" : "INACTIVE"
  mfa_configuration        = var.mfa_configuration
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]
  # Access token customization (the V2_0 pre token generation event) needs the Essentials tier.
  user_pool_tier = "ESSENTIALS"

  # The tenant of the user. An administrator sets it; the app client cannot write it (write_attributes below), so a user
  # cannot choose a tenant. The pre token generation trigger copies it into the tokens as the tenant_id claim.
  schema {
    name                     = "tenant_id"
    attribute_data_type      = "String"
    mutable                  = true
    developer_only_attribute = false
    string_attribute_constraints {
      min_length = 1
      max_length = 128
    }
  }

  dynamic "lambda_config" {
    for_each = var.tenant_claim_trigger_enabled ? [1] : []
    content {
      pre_token_generation_config {
        lambda_arn     = var.tenant_claim_lambda_arn
        lambda_version = "V2_0"
      }
    }
  }

  software_token_mfa_configuration {
    enabled = true
  }

  password_policy {
    minimum_length                   = 14
    require_lowercase                = true
    require_uppercase                = true
    require_numbers                  = true
    require_symbols                  = true
    temporary_password_validity_days = 3
  }

  # Users are invited; there is no public sign-up.
  admin_create_user_config {
    allow_admin_create_user_only = true
  }

  account_recovery_setting {
    recovery_mechanism {
      name     = "verified_email"
      priority = 1
    }
  }

  tags = var.tags
}

# The approval API checks this group besides the scope hitl:approve. A scope belongs to the app client, so every user
# of the client could ask for it; the group is what separates an approver from other users.
resource "aws_cognito_user_group" "approvers" {
  name         = var.approver_group_name
  user_pool_id = aws_cognito_user_pool.this.id
  description  = "May decide human approvals of payments of 250 USD or more. Never the person who asked."
}

resource "aws_cognito_user_pool_domain" "this" {
  domain       = var.cognito_domain_prefix
  user_pool_id = aws_cognito_user_pool.this.id
}

locals {
  # The three scopes that the demo tools check (finding F2). They are not issued unless you ask for them.
  demo_scopes = {
    "public-issue:read"  = "Read public issues (demo tool; its text is untrusted)"
    "private-repo:write" = "Write files to the private repository (demo tool)"
    "customer-db:read"   = "Read customer records (demo tool)"
  }
  scopes = merge(var.oauth_scopes, var.enable_demo_scopes ? local.demo_scopes : {})
}

resource "aws_cognito_resource_server" "shield" {
  identifier   = var.resource_server_identifier
  name         = "${var.name_prefix}-api"
  user_pool_id = aws_cognito_user_pool.this.id

  dynamic "scope" {
    for_each = local.scopes
    content {
      scope_name        = scope.key
      scope_description = scope.value
    }
  }
}

resource "aws_cognito_user_pool_client" "web" {
  name         = "${var.name_prefix}-playground"
  user_pool_id = aws_cognito_user_pool.this.id

  # Public client: the Playground BFF uses PKCE S256 and holds no client secret.
  generate_secret                      = false
  allowed_oauth_flows_user_pool_client = true
  allowed_oauth_flows                  = ["code"]
  allowed_oauth_scopes                 = concat(["openid", "email"], [for s in keys(local.scopes) : "${var.resource_server_identifier}/${s}"])
  supported_identity_providers         = ["COGNITO"]
  callback_urls                        = var.callback_urls
  logout_urls                          = var.logout_urls

  explicit_auth_flows           = ["ALLOW_REFRESH_TOKEN_AUTH"]
  prevent_user_existence_errors = "ENABLED"
  # Users may change these. custom:tenant_id is not among them: only an administrator sets the tenant.
  write_attributes        = ["email", "name"]
  enable_token_revocation = true

  access_token_validity  = 60
  id_token_validity      = 60
  refresh_token_validity = 12
  token_validity_units {
    access_token  = "minutes"
    id_token      = "minutes"
    refresh_token = "hours"
  }

  depends_on = [aws_cognito_resource_server.shield]
}

check "tenant_claim_trigger" {
  assert {
    condition     = !var.tenant_claim_trigger_enabled || var.tenant_claim_lambda_arn != null
    error_message = "tenant_claim_trigger_enabled needs tenant_claim_lambda_arn."
  }
}

resource "aws_lambda_permission" "tenant_claim" {
  count         = var.tenant_claim_trigger_enabled ? 1 : 0
  statement_id  = "CognitoPreTokenGeneration"
  action        = "lambda:InvokeFunction"
  function_name = var.tenant_claim_lambda_arn
  principal     = "cognito-idp.amazonaws.com"
  source_arn    = aws_cognito_user_pool.this.arn
}
