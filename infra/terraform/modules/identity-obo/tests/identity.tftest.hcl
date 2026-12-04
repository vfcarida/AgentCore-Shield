# Offline tests with mock providers: `terraform test` in this directory.

mock_provider "aws" {
  mock_ephemeral "aws_secretsmanager_secret_version" {
    defaults = { secret_string = "{\"client_id\":\"downstream-client\",\"client_secret\":\"not-a-real-secret\"}" }
  }
  mock_resource "aws_bedrockagentcore_oauth2_credential_provider" {
    defaults = { credential_provider_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:token-vault/default/oauth2credentialprovider/shield-obo" }
  }
}

variables {
  name_prefix                   = "shield"
  kms_key_arn                   = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  client_credentials_secret_arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:shield/obo-client-AbCdEf"
  downstream_discovery_url      = "https://idp.example.com/.well-known/openid-configuration"
}

run "external_mode_keeps_secret_out_of_state" {
  command = apply

  variables {
    credentials_mode   = "external"
    external_client_id = "downstream-client"
  }

  assert {
    condition     = aws_bedrockagentcore_oauth2_credential_provider.obo.oauth2_provider_config[0].custom_oauth2_provider_config[0].client_secret_source == "EXTERNAL"
    error_message = "External mode sets client_secret_source = EXTERNAL."
  }
  assert {
    condition     = aws_bedrockagentcore_oauth2_credential_provider.obo.oauth2_provider_config[0].custom_oauth2_provider_config[0].client_secret == null
    error_message = "No client secret is passed to the resource in external mode."
  }
  assert {
    condition     = aws_bedrockagentcore_oauth2_credential_provider.obo.oauth2_provider_config[0].custom_oauth2_provider_config[0].on_behalf_of_token_exchange_config[0].grant_type == "TOKEN_EXCHANGE"
    error_message = "The default OBO grant is TOKEN_EXCHANGE (RFC 8693), as in the SDK."
  }
  assert {
    condition     = aws_bedrockagentcore_token_vault_cmk.this[0].kms_configuration[0].key_type == "CustomerManagedKey"
    error_message = "The token vault uses the customer managed key."
  }
}

run "write_only_mode_reads_secret_ephemerally" {
  command = apply


  assert {
    condition     = aws_bedrockagentcore_oauth2_credential_provider.obo.oauth2_provider_config[0].custom_oauth2_provider_config[0].client_id == null && aws_bedrockagentcore_oauth2_credential_provider.obo.oauth2_provider_config[0].custom_oauth2_provider_config[0].client_secret == null
    error_message = "write_only mode stores neither the client ID nor the secret in state."
  }
  assert {
    condition     = aws_bedrockagentcore_oauth2_credential_provider.obo.oauth2_provider_config[0].custom_oauth2_provider_config[0].client_credentials_wo_version == 1
    error_message = "The write-only credentials carry a version."
  }
}

run "jwt_authorization_grant_has_no_actor_config" {
  command = apply

  variables {
    credentials_mode   = "external"
    external_client_id = "downstream-client"
    obo_grant_type     = "JWT_AUTHORIZATION_GRANT"
  }

  assert {
    condition     = length(aws_bedrockagentcore_oauth2_credential_provider.obo.oauth2_provider_config[0].custom_oauth2_provider_config[0].on_behalf_of_token_exchange_config[0].token_exchange_grant_type_config) == 0
    error_message = "RFC 7523 grants have no token exchange actor configuration."
  }
}

run "external_mode_needs_client_id" {
  command = plan

  variables {
    credentials_mode = "external"
  }

  expect_failures = [aws_bedrockagentcore_oauth2_credential_provider.obo]
}
