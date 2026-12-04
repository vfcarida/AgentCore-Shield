# AgentCore Identity for on-behalf-of token exchange (RFC 8693 TOKEN_EXCHANGE, or RFC 7523
# JWT_AUTHORIZATION_GRANT) to downstream OAuth resources, plus workload identities and the token
# vault customer managed key.
#
# The OAuth client secret never enters Terraform state or a variable:
# - credentials_mode = "write_only" (default): the client ID and secret are read from Secrets
#   Manager with an ephemeral resource and passed to the write-only client_id_wo and
#   client_secret_wo arguments. Bump credentials_version to push a rotated secret.
# - credentials_mode = "external": client_secret_source = "EXTERNAL" with client_secret_config;
#   AgentCore reads the secret from Secrets Manager itself. Only the client ID (not a secret)
#   is in state.

ephemeral "aws_secretsmanager_secret_version" "oauth_client" {
  count     = var.credentials_mode == "write_only" ? 1 : 0
  secret_id = var.client_credentials_secret_arn
}

locals {
  wo_credentials = var.credentials_mode == "write_only" ? jsondecode(ephemeral.aws_secretsmanager_secret_version.oauth_client[0].secret_string) : null
}

resource "aws_bedrockagentcore_token_vault_cmk" "this" {
  count = var.manage_token_vault_cmk ? 1 : 0

  kms_configuration {
    key_type    = "CustomerManagedKey"
    kms_key_arn = var.kms_key_arn
  }
}

resource "aws_bedrockagentcore_workload_identity" "this" {
  for_each                            = var.workload_identities
  name                                = "${var.name_prefix}-${each.key}"
  allowed_resource_oauth2_return_urls = each.value.allowed_return_urls
  tags                                = var.tags
}

resource "aws_bedrockagentcore_oauth2_credential_provider" "obo" {
  name                       = "${var.name_prefix}-obo"
  credential_provider_vendor = "CustomOauth2"

  oauth2_provider_config {
    custom_oauth2_provider_config {
      # write_only mode
      client_id_wo                  = var.credentials_mode == "write_only" ? local.wo_credentials[var.client_id_json_key] : null
      client_secret_wo              = var.credentials_mode == "write_only" ? local.wo_credentials[var.client_secret_json_key] : null
      client_credentials_wo_version = var.credentials_mode == "write_only" ? var.credentials_version : null

      # external mode
      client_id            = var.credentials_mode == "external" ? var.external_client_id : null
      client_secret_source = var.credentials_mode == "external" ? "EXTERNAL" : null
      dynamic "client_secret_config" {
        for_each = var.credentials_mode == "external" ? [1] : []
        content {
          secret_id = var.client_credentials_secret_arn
          json_key  = var.client_secret_json_key
        }
      }

      client_authentication_method = var.client_authentication_method

      oauth_discovery {
        discovery_url = var.downstream_discovery_url
      }

      on_behalf_of_token_exchange_config {
        grant_type = var.obo_grant_type
        dynamic "token_exchange_grant_type_config" {
          for_each = var.obo_grant_type == "TOKEN_EXCHANGE" ? [1] : []
          content {
            actor_token_content = var.actor_token_content
            actor_token_scopes  = var.actor_token_content == "M2M" ? var.actor_token_scopes : null
          }
        }
      }
    }
  }

  tags = var.tags

  lifecycle {
    precondition {
      condition     = var.credentials_mode != "external" || var.external_client_id != null
      error_message = "external_client_id is required when credentials_mode is external."
    }
  }

  depends_on = [aws_bedrockagentcore_token_vault_cmk.this]
}
