# Cognito user pool for the Playground (Hosted UI, Authorization Code + PKCE, public client)
# and the JWT authorizers of the Gateways and Runtimes.

resource "aws_cognito_user_pool" "this" {
  name                     = "${var.name_prefix}-users"
  deletion_protection      = var.cognito_deletion_protection ? "ACTIVE" : "INACTIVE"
  mfa_configuration        = var.mfa_configuration
  username_attributes      = ["email"]
  auto_verified_attributes = ["email"]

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
  enable_token_revocation       = true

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
