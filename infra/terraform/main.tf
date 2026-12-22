# AgentCore Shield on Terraform. Controls come only from control-library/ (rendered by
# modules/control-renderer); see verify_parity.py for the catalog-to-resource mapping.

locals {
  control_library_dir = "${path.root}/../../control-library"
  tool_schema_dir     = "${path.root}/../../tools/mcp-lambdas/schemas"
  lambda_package_dir  = coalesce(var.lambda_package_dir, "${path.root}/../../dist/lambdas")

  # Schemas that only exist for the pin guard: no tool Lambda serves them.
  pin_only_schemas = ["triage-tools", "memory-forensics"]

  # One Gateway target for each tool schema the MCP tools Lambda serves, plus the targets given by hand.
  mcp_lambda_targets = merge(
    {
      for f in(var.create_mcp_tools ? fileset(local.tool_schema_dir, "*.json") : []) : trimsuffix(f, ".json") => {
        lambda_arn  = module.mcp_tools[0].lambda_arn
        schema      = null
        description = "Tools of ${trimsuffix(f, ".json")} (MCP tools Lambda)"
      } if !contains(local.pin_only_schemas, trimsuffix(f, ".json"))
    },
    { for k, t in var.mcp_lambda_targets : k => { lambda_arn = t.lambda_arn, schema = t.schema, description = t.description } },
  )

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
  enable_demo_scopes           = var.enable_demo_scopes
  mfa_configuration            = var.cognito_mfa_configuration
  callback_urls                = var.callback_urls
  logout_urls                  = var.logout_urls
  alert_emails                 = var.alert_emails
  monthly_budget_usd           = var.monthly_budget_usd
  create_anomaly_monitor       = var.create_anomaly_monitor
  existing_anomaly_monitor_arn = var.existing_anomaly_monitor_arn
  cognito_deletion_protection  = var.deletion_protection
  alert_on_policy_changes      = var.alert_on_policy_changes
  kms_deletion_window_days     = var.kms_deletion_window_days
  # The tenant claim trigger is created with the interceptors. Without create_lambdas, attach your own trigger.
  tenant_claim_trigger_enabled = var.create_lambdas
  tenant_claim_lambda_arn      = var.create_lambdas ? module.lambdas[0].tenant_claim_function_arn : null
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

  deletion_protection = var.deletion_protection

  name_prefix         = var.name_prefix
  tags                = local.tags
  package_dir         = local.lambda_package_dir
  kms_key_arn         = module.security_foundation.data_kms_key_arn
  alert_topic_arn     = module.security_foundation.alerts_topic_arn
  gateway_name        = "${var.name_prefix}-mcp"
  architecture        = var.lambda_architecture
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  log_retention_days  = var.log_retention_days
}

module "hitl" {
  count  = var.create_hitl ? 1 : 0
  source = "./modules/hitl"

  deletion_protection = var.deletion_protection

  name_prefix         = var.name_prefix
  tags                = local.tags
  package_dir         = local.lambda_package_dir
  control_library_dir = local.control_library_dir
  kms_key_arn         = module.security_foundation.data_kms_key_arn
  approval_topic_arn  = var.hitl_approval_topic_arn
  approver_emails     = var.approver_emails
  approver_group      = module.security_foundation.approver_group_name
  jwt_issuer          = module.security_foundation.issuer
  jwt_audience        = [module.security_foundation.web_client_id]
  architecture        = var.lambda_architecture
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  log_retention_days  = var.log_retention_days
}

module "mcp_tools" {
  count  = var.create_mcp_tools ? 1 : 0
  source = "./modules/mcp-tools"

  name_prefix                 = var.name_prefix
  tags                        = local.tags
  package_dir                 = local.lambda_package_dir
  kms_key_arn                 = module.security_foundation.data_kms_key_arn
  approvals_table_name        = module.hitl[0].approvals_table_name
  approvals_table_arn         = module.hitl[0].approvals_table_arn
  architecture                = var.lambda_architecture
  adot_layer_arn              = var.adot_layer_arn
  adot_sampling_ratio         = var.adot_sampling_ratio
  enable_adversarial_fixtures = var.enable_adversarial_fixtures
  log_retention_days          = var.log_retention_days
  # The claim compliance check (policy-auditor___check_claim_compliance) applies this guardrail behind the Gateway.
  guardrail_arn     = module.guardrails_ar.guardrail_arn
  guardrail_version = module.guardrails_ar.guardrail_version
  # The guardrail's cross-Region profile and Automated Reasoning policy, which ApplyGuardrail also checks.
  guardrail_profile_id                   = module.guardrails_ar.guardrail_profile_id
  automated_reasoning_policy_version_arn = module.guardrails_ar.automated_reasoning_policy_version_arn
}

module "gdpr_erasure" {
  count  = var.create_gdpr_erasure ? 1 : 0
  source = "./modules/gdpr-erasure"

  deletion_protection = var.deletion_protection

  name_prefix          = var.name_prefix
  tags                 = local.tags
  package_dir          = local.lambda_package_dir
  kms_key_arn          = module.security_foundation.data_kms_key_arn
  memory_id            = module.memory_s3vectors.memory_id
  memory_arn           = module.memory_s3vectors.memory_arn
  baseline_table_name  = module.lambdas[0].baseline_table_name
  baseline_table_arn   = module.lambdas[0].baseline_table_arn
  rate_table_name      = module.lambdas[0].rate_table_name
  rate_table_arn       = module.lambdas[0].rate_table_arn
  approvals_table_name = var.create_hitl ? module.hitl[0].approvals_table_name : null
  approvals_table_arn  = var.create_hitl ? module.hitl[0].approvals_table_arn : null
  approvals_mode       = var.erasure_approvals_mode
  architecture         = var.lambda_architecture
  adot_layer_arn       = var.adot_layer_arn
  adot_sampling_ratio  = var.adot_sampling_ratio
  log_retention_days   = var.log_retention_days
}

module "audit_trail" {
  count  = var.create_audit_trail ? 1 : 0
  source = "./modules/audit-trail"

  name_prefix              = var.name_prefix
  tags                     = local.tags
  retention_days           = var.audit_retention_days
  key_deletion_window_days = var.kms_deletion_window_days
  object_lock_mode         = var.audit_object_lock_mode
  bypass_principal_arns    = var.audit_bypass_principal_arns
  data_event_resource_types = coalesce(var.audit_data_event_resource_types, [
    "AWS::BedrockAgentCore::Gateway",
    "AWS::BedrockAgentCore::Memory",
    "AWS::BedrockAgentCore::Runtime",
    "AWS::BedrockAgentCore::PolicyEngine",
    "AWS::Bedrock::Guardrail",
    "AWS::Bedrock::Model",
  ])
}

module "canary" {
  count  = var.create_canary ? 1 : 0
  source = "./modules/canary"

  name_prefix           = var.name_prefix
  tags                  = local.tags
  package_file          = coalesce(var.canary_package_file, "${path.root}/../../dist/canary/gateway-canary.zip")
  gateway_url           = module.gateway_policy.mcp_gateway_url
  alarm_topic_arn       = module.security_foundation.alerts_topic_arn
  kms_key_arn           = module.security_foundation.data_kms_key_arn
  schedule_minutes      = var.canary_schedule_minutes
  latency_ms            = var.canary_latency_ms
  success_threshold_pct = var.canary_success_threshold_pct
}

module "gateway_policy" {
  source = "./modules/gateway-policy"

  force_destroy = !var.deletion_protection

  name_prefix                     = var.name_prefix
  tags                            = local.tags
  control_library_dir             = local.control_library_dir
  kms_key_arn                     = module.security_foundation.data_kms_key_arn
  jwt_discovery_url               = module.security_foundation.discovery_url
  jwt_allowed_clients             = [module.security_foundation.web_client_id]
  request_interceptor_lambda_arn  = var.create_lambdas ? module.lambdas[0].request_interceptor_arn : var.request_interceptor_lambda_arn
  response_interceptor_lambda_arn = var.create_lambdas ? module.lambdas[0].response_interceptor_arn : var.response_interceptor_lambda_arn
  hitl_state_machine_arn          = var.create_hitl ? module.hitl[0].state_machine_arn : var.hitl_state_machine_arn
  enable_hitl_target              = var.create_hitl || var.hitl_state_machine_arn != null
  memory_arn                      = module.memory_s3vectors.memory_arn

  mcp_lambda_targets = {
    for k, t in local.mcp_lambda_targets : k => {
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

# SLO dashboard and burn-rate alarms for the MCP Gateway (docs/SLO.md). The function names are fixed by the
# modules that create them, so they are known at plan time.
module "slo" {
  count  = var.create_slo ? 1 : 0
  source = "./modules/slo"

  name_prefix     = var.name_prefix
  tags            = local.tags
  gateway_arn     = module.gateway_policy.mcp_gateway_arn
  alarm_topic_arn = module.security_foundation.alerts_topic_arn
  function_names = concat(
    var.create_lambdas ? ["${var.name_prefix}-request-pipeline", "${var.name_prefix}-response-pii-scrubber", "${var.name_prefix}-tenant-claim"] : [],
    var.create_mcp_tools ? ["${var.name_prefix}-mcp-tools"] : [],
    var.create_hitl ? ["${var.name_prefix}-hitl-register", "${var.name_prefix}-hitl-callback"] : [],
    var.create_registry_publisher ? ["${var.name_prefix}-registry-publisher"] : [],
    var.create_gdpr_erasure ? ["${var.name_prefix}-gdpr-erasure"] : [],
  )
  include_hitl             = var.create_hitl
  include_policy           = true
  policy_engine_id         = element(split("/", module.gateway_policy.policy_engine_arn), 1)
  drift_alarm_name         = "${var.name_prefix}-drift-detected"
  state_machine_arn        = var.create_hitl ? module.hitl[0].state_machine_arn : null
  approval_api_id          = var.create_hitl ? module.hitl[0].api_id : null
  availability_target_pct  = var.slo_availability_target_pct
  latency_slo_ms           = var.slo_latency_ms
  include_agentcore_layers = var.slo_include_agentcore_layers
  alarm_on_no_traffic      = var.slo_alarm_on_no_traffic
  no_traffic_minutes       = var.slo_no_traffic_minutes
}
module "memory_s3vectors" {
  source = "./modules/memory-s3vectors"

  force_destroy = !var.deletion_protection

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
  # No runtime applies the guardrail itself: the policy auditor's check runs in the MCP tools Lambda behind the
  # Gateway, so the runtime roles get no bedrock:ApplyGuardrail.
  vector_index_arn = module.memory_s3vectors.vector_index_arn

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
  publisher_lambda_arn = var.create_registry_publisher ? module.registry_publisher[0].function_arn : var.registry_publisher_lambda_arn
  enable_publisher     = var.create_registry_publisher || var.registry_publisher_lambda_arn != null
}

module "registry_publisher" {
  count  = var.create_registry_publisher ? 1 : 0
  source = "./modules/registry-publisher"

  name_prefix                = var.name_prefix
  tags                       = local.tags
  package_dir                = local.lambda_package_dir
  kms_key_arn                = module.security_foundation.data_kms_key_arn
  registry_id                = module.registry_obs.registry_id
  registry_arn               = module.registry_obs.registry_arn
  card_signing_key_arn       = module.security_foundation.card_signing_kms_key_arn
  manifest_kid               = var.registry_manifest_kid
  cloudfront_distribution_id = var.registry_cloudfront_distribution_id
  architecture               = var.lambda_architecture
  adot_layer_arn             = var.adot_layer_arn
  adot_sampling_ratio        = var.adot_sampling_ratio
  log_retention_days         = var.log_retention_days
}

module "org_scps" {
  count  = var.enable_org_scps ? 1 : 0
  source = "./modules/org-scps"

  name_prefix                    = var.name_prefix
  tags                           = local.tags
  control_library_dir            = local.control_library_dir
  approved_mcp_service_principal = var.approved_mcp_service_principal
  target_ids                     = var.scp_target_ids
  policy_admin_principal_arn     = var.policy_admin_principal_arn
}

# EventBridge receives "AWS API Call via CloudTrail" events only while a trail logs management events. Without one the
# policy-change alert never fires (first live run: no trail, UpdateGateway matched nothing). A warning, because the
# account may already have a trail that this stack does not manage.
check "policy_change_alert_needs_a_trail" {
  assert {
    condition     = !var.alert_on_policy_changes || var.create_audit_trail
    error_message = "alert_on_policy_changes needs a CloudTrail trail with management events in this account. Set create_audit_trail = true, or make sure a trail you already have is logging."
  }
}
