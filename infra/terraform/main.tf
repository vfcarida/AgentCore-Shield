# AgentCore Shield on Terraform. Controls come only from control-library/ (rendered by
# modules/control-renderer); see verify_parity.py for the catalog-to-resource mapping.

locals {
  control_library_dir = "${path.root}/../../control-library"
  tool_schema_dir     = "${path.root}/../../tools/mcp-lambdas/schemas"

  tags = merge(var.tags, {
    project     = "agentcore-shield"
    environment = var.environment
    managed_by  = "terraform"
  })

  runtimes = {
    for k, r in var.runtimes : k => {
      description                     = r.description
      container_uri                   = r.container_uri
      server_protocol                 = r.server_protocol
      inbound_auth                    = r.inbound_auth
      idle_session_timeout_seconds    = r.idle_session_timeout_seconds
      environment_variables           = r.environment_variables
      bedrock_model_arns              = r.bedrock_model_arns
      invokes                         = r.invokes
      query_vectors                   = r.query_vectors
      oauth2_credential_provider_arns = r.use_obo && var.obo != null ? [module.identity_obo[0].oauth2_credential_provider_arn] : []
      oauth2_secret_arns              = r.use_obo && var.obo != null ? module.identity_obo[0].oauth2_secret_arns : []
      kms_sign_key_arns               = r.sign_cards ? [module.security_foundation.card_signing_kms_key_arn] : []
    }
  }
}

module "security_foundation" {
  source = "./modules/security-foundation"

  name_prefix                  = var.name_prefix
  tags                         = local.tags
  cognito_domain_prefix        = var.cognito_domain_prefix
  callback_urls                = var.callback_urls
  logout_urls                  = var.logout_urls
  alert_emails                 = var.alert_emails
  monthly_budget_usd           = var.monthly_budget_usd
  create_anomaly_monitor       = var.create_anomaly_monitor
  existing_anomaly_monitor_arn = var.existing_anomaly_monitor_arn
}

module "guardrails_ar" {
  source = "./modules/guardrails-ar"

  name_prefix         = var.name_prefix
  tags                = local.tags
  control_library_dir = local.control_library_dir
  kms_key_arn         = module.security_foundation.data_kms_key_arn
}

module "identity_obo" {
  count  = var.obo == null ? 0 : 1
  source = "./modules/identity-obo"

  name_prefix                   = var.name_prefix
  tags                          = local.tags
  kms_key_arn                   = module.security_foundation.data_kms_key_arn
  client_credentials_secret_arn = var.obo.client_credentials_secret_arn
  downstream_discovery_url      = var.obo.downstream_discovery_url
  credentials_mode              = var.obo.credentials_mode
  credentials_version           = var.obo.credentials_version
  external_client_id            = var.obo.external_client_id
  obo_grant_type                = var.obo.grant_type
}

module "lambdas" {
  count  = var.create_lambdas ? 1 : 0
  source = "./modules/lambdas"

  name_prefix         = var.name_prefix
  tags                = local.tags
  package_dir         = coalesce(var.lambda_package_dir, "${path.root}/../../dist/lambdas")
  kms_key_arn         = module.security_foundation.data_kms_key_arn
  alert_topic_arn     = module.security_foundation.alerts_topic_arn
  gateway_name        = "${var.name_prefix}-mcp"
  architecture        = var.lambda_architecture
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
}

module "gateway_policy" {
  source = "./modules/gateway-policy"

  name_prefix                     = var.name_prefix
  tags                            = local.tags
  control_library_dir             = local.control_library_dir
  kms_key_arn                     = module.security_foundation.data_kms_key_arn
  jwt_discovery_url               = module.security_foundation.discovery_url
  jwt_allowed_clients             = [module.security_foundation.web_client_id]
  request_interceptor_lambda_arn  = var.create_lambdas ? module.lambdas[0].request_interceptor_arn : var.request_interceptor_lambda_arn
  response_interceptor_lambda_arn = var.create_lambdas ? module.lambdas[0].response_interceptor_arn : var.response_interceptor_lambda_arn
  hitl_state_machine_arn          = var.hitl_state_machine_arn
  memory_arn                      = module.memory_s3vectors.memory_arn

  mcp_lambda_targets = {
    for k, t in var.mcp_lambda_targets : k => {
      lambda_arn       = t.lambda_arn
      tool_schema_file = "${local.tool_schema_dir}/${coalesce(t.schema, k)}.json"
      description      = t.description
    }
  }

  runtime_targets = {
    for k in var.http_gateway_runtime_targets : k => {
      runtime_arn = module.runtime_v2.runtime_arns[k]
      description = "AgentCore Runtime ${k}"
    }
  }
}

module "memory_s3vectors" {
  source = "./modules/memory-s3vectors"

  name_prefix                 = var.name_prefix
  tags                        = local.tags
  control_library_dir         = local.control_library_dir
  kms_key_arn                 = module.security_foundation.data_kms_key_arn
  vector_bucket_name          = var.vector_bucket_name
  vector_writer_role_arns     = var.vector_writer_role_arns
  vector_reader_role_arns     = [for k, arn in module.runtime_v2.runtime_role_arns : arn if var.runtimes[k].query_vectors]
  set_index_mode_with_aws_cli = var.set_index_mode_with_aws_cli

  # The Memory connector lives on the HTTP Gateway (an HTTP target).
  memory_gateway_arn      = module.gateway_policy.http_gateway_arn
  memory_gateway_role_arn = module.gateway_policy.http_gateway_role_arn
}

module "runtime_v2" {
  source = "./modules/runtime-v2"

  name_prefix         = var.name_prefix
  tags                = local.tags
  kms_key_arn         = module.security_foundation.data_kms_key_arn
  runtimes            = local.runtimes
  private_vpc         = var.private_vpc
  jwt_discovery_url   = module.security_foundation.discovery_url
  jwt_allowed_clients = [module.security_foundation.web_client_id]
  guardrail_arn       = module.guardrails_ar.guardrail_arn
  vector_index_arn    = module.memory_s3vectors.vector_index_arn

  extra_log_sources = {
    "gateway-mcp"  = { arn = module.gateway_policy.mcp_gateway_arn }
    "gateway-http" = { arn = module.gateway_policy.http_gateway_arn }
    "memory"       = { arn = module.memory_s3vectors.memory_arn }
  }
}

module "registry_obs" {
  source = "./modules/registry-obs"

  name_prefix          = var.name_prefix
  tags                 = local.tags
  kms_key_arn          = module.security_foundation.data_kms_key_arn
  persona_principals   = var.registry_persona_principals
  publisher_lambda_arn = var.registry_publisher_lambda_arn
}

module "org_scps" {
  count  = var.enable_org_scps ? 1 : 0
  source = "./modules/org-scps"

  name_prefix                    = var.name_prefix
  tags                           = local.tags
  control_library_dir            = local.control_library_dir
  approved_mcp_service_principal = var.approved_mcp_service_principal
  target_ids                     = var.scp_target_ids
}
