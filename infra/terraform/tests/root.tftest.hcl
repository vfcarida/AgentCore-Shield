# Wires every module together with mock providers (no AWS credentials):
#   terraform -chdir=infra/terraform test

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
  mock_ephemeral "aws_secretsmanager_secret_version" {
    defaults = { secret_string = "{\"client_id\":\"downstream-client\",\"client_secret\":\"not-a-real-secret\"}" }
  }
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/shield-role" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-fn" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-x" }
  }
  mock_resource "aws_ssm_parameter" {
    defaults = { arn = "arn:aws:ssm:us-east-1:111122223333:parameter/shield/pins/mcp-tools" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:111122223333:shield-alerts" }
  }
  mock_resource "aws_cloudwatch_composite_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-slo-composite" }
  }
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-x" }
  }
  mock_resource "aws_cognito_user_pool" {
    defaults = {
      id       = "us-east-1_Example"
      arn      = "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_Example"
      endpoint = "cognito-idp.us-east-1.amazonaws.com/us-east-1_Example"
    }
  }
  mock_resource "aws_cognito_user_pool_client" {
    defaults = { id = "exampleclientid" }
  }
  mock_resource "aws_bedrockagentcore_policy_engine" {
    defaults = {
      policy_engine_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:policy-engine/shield_policies-abcde12345"
      policy_engine_id  = "shield_policies-abcde12345"
    }
  }
  mock_resource "aws_bedrockagentcore_gateway" {
    defaults = { gateway_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-gw-abc123", gateway_url = "https://abc123def4.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::shield-tool-schemas-111122223333-us-east-1" }
  }
  mock_resource "aws_bedrockagentcore_agent_runtime" {
    defaults = { agent_runtime_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/shield_rt-AbC123" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/vendedlogs/bedrock-agentcore/shield/x" }
  }
  mock_resource "aws_cloudwatch_log_delivery_destination" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:delivery-destination:shield-x" }
  }
  mock_resource "aws_s3vectors_vector_bucket" {
    defaults = { vector_bucket_arn = "arn:aws:s3vectors:us-east-1:111122223333:bucket/shield-vectors" }
  }
  mock_resource "aws_s3vectors_index" {
    defaults = { index_arn = "arn:aws:s3vectors:us-east-1:111122223333:bucket/shield-vectors/index/shield-rag" }
  }
  mock_resource "aws_bedrockagentcore_oauth2_credential_provider" {
    defaults = { credential_provider_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:token-vault/default/oauth2credentialprovider/shield-obo" }
  }
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:111122223333:rule/shield-registry-publisher" }
  }
  mock_resource "aws_sfn_state_machine" {
    defaults = { arn = "arn:aws:states:us-east-1:111122223333:stateMachine:shield-high-value-disbursement-hitl" }
  }
  mock_resource "aws_apigatewayv2_api" {
    defaults = { execution_arn = "arn:aws:execute-api:us-east-1:111122223333:abc123", api_endpoint = "https://abc123.execute-api.us-east-1.amazonaws.com" }
  }
}

mock_provider "awscc" {
  mock_resource "awscc_bedrockagentcore_memory" {
    defaults = { memory_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/shield_memory-abcdefghij", memory_id = "shield_memory-abcdefghij" }
  }
  mock_resource "awscc_bedrock_automated_reasoning_policy" {
    defaults = {
      policy_arn      = "arn:aws:bedrock:us-east-1:111122223333:automated-reasoning-policy/abcdefghij12"
      definition_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
  }
  mock_resource "awscc_bedrock_automated_reasoning_policy_version" {
    defaults = { version = "1" }
  }
  mock_resource "awscc_bedrock_guardrail" {
    defaults = { guardrail_arn = "arn:aws:bedrock:us-east-1:111122223333:guardrail/abcdefghij12" }
  }
  mock_resource "awscc_agentregistry_registry" {
    defaults = { registry_arn = "arn:aws:agent-registry:us-east-1:111122223333:registry/abcdefghij" }
  }
}

mock_provider "time" {}

variables {
  cognito_domain_prefix           = "shield-demo-auth"
  callback_urls                   = ["https://playground.example.com/api/auth/callback"]
  request_interceptor_lambda_arn  = "arn:aws:lambda:us-east-1:111122223333:function:shield-request-pipeline"
  response_interceptor_lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-response-pii-scrubber"
  hitl_state_machine_arn          = "arn:aws:states:us-east-1:111122223333:stateMachine:high-value-disbursement-hitl"
  vector_bucket_name              = "shield-vectors"
  vector_writer_role_arns         = ["arn:aws:iam::111122223333:role/shield-seeder"]
  set_index_mode_with_aws_cli     = false

  mcp_lambda_targets = {
    "finance-tools"  = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-finance-tools" }
    "customer-db"    = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-customer-db" }
    "policy-auditor" = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-customer-db" }
    "private-repo"   = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-customer-db" }
    "public-issue"   = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-customer-db" }
  }

  runtimes = {
    supervisor = {
      container_uri   = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/supervisor-agui@sha256:0000000000000000000000000000000000000000000000000000000000000000"
      server_protocol = "AGUI"
      inbound_auth    = "jwt"
      invokes         = ["triage"]
      query_vectors   = true
      use_obo         = true
    }
    supervisor-red = {
      container_uri   = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/supervisor-agui@sha256:0000000000000000000000000000000000000000000000000000000000000000"
      server_protocol = "AGUI"
      inbound_auth    = "jwt"
    }
    triage = {
      container_uri   = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/triage-a2a:1.4.2"
      server_protocol = "A2A"
      sign_cards      = true
    }
  }

  obo = {
    client_credentials_secret_arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:shield/obo-client-AbCdEf"
    downstream_discovery_url      = "https://idp.example.com/.well-known/openid-configuration"
  }

  registry_persona_principals = {
    Admin   = ["arn:aws:iam::111122223333:role/platform-admin"]
    Curator = ["arn:aws:iam::111122223333:role/security-reviewer"]
  }

  # The policy-change alert needs a CloudTrail trail (check policy_change_alert_needs_a_trail). The runs below create
  # none, so the alert is off unless a run turns both on.
  alert_on_policy_changes = false
}

run "wires_all_modules" {
  command = apply

  assert {
    condition     = length(output.policy_names["definition.cedar"]) == 16 && length(output.policy_names["definition.policy"]) == 3
    error_message = "Every statement whose tools have a target is loaded (16 Cedar, 3 Guardrails/Dogwood); the triage-tools and memory-forensics statements are not."
  }
  assert {
    condition     = output.playground_env.COGNITO_CLIENT_ID == "exampleclientid" && startswith(output.playground_env.COGNITO_DOMAIN, "https://shield-demo-auth.auth.us-east-1.amazoncognito.com")
    error_message = "The Playground BFF settings are exported."
  }
  assert {
    condition     = output.playground_env.SHIELD_BLUE_RUNTIME_ARN != null && output.playground_env.SHIELD_RED_RUNTIME_ARN != null
    error_message = "Blue and Red Supervisor runtimes are separate deployments."
  }
  assert {
    condition     = output.obo_credential_provider == "shield-obo"
    error_message = "The OBO credential provider is created when obo is set."
  }
  assert {
    condition     = length(module.org_scps) == 0
    error_message = "The SCP module is off by default."
  }
}

run "no_runtime_role_may_apply_the_guardrail" {
  command = apply
  assert {
    condition     = module.runtime_v2.guardrail_granted == false
    error_message = "The policy auditor checks claims through the Gateway; no runtime role gets bedrock:ApplyGuardrail."
  }
}

run "sandbox_profile" {
  command = apply
  variables {
    lambda_package_dir              = "./modules/lambdas/tests/fixtures/package"
    create_lambdas                  = true
    create_hitl                     = true
    create_mcp_tools                = true
    request_interceptor_lambda_arn  = null
    response_interceptor_lambda_arn = null
    hitl_state_machine_arn          = null
    mcp_lambda_targets              = {}
    # --- sandbox profile: begin ---
    deletion_protection       = false
    kms_deletion_window_days  = 7
    log_retention_days        = 1
    create_slo                = false
    create_audit_trail        = false
    create_canary             = false
    create_registry_publisher = false
    create_gdpr_erasure       = false
    enable_org_scps           = false
    # --- sandbox profile: end ---
  }
  assert {
    condition     = module.security_foundation.cognito_deletion_protection == "INACTIVE"
    error_message = "The sandbox user pool can be deleted."
  }
  assert {
    condition     = !module.lambdas[0].deletion_protection && !module.hitl[0].deletion_protection
    error_message = "The sandbox tables can be deleted."
  }
  assert {
    condition     = module.gateway_policy.force_destroy && module.memory_s3vectors.force_destroy
    error_message = "Destroy empties the tool-schema and vector buckets in the sandbox."
  }
  assert {
    condition     = module.security_foundation.kms_deletion_window_days == 7
    error_message = "The sandbox keys use the shortest deletion window."
  }
  assert {
    condition     = length(module.audit_trail) == 0 && length(module.canary) == 0 && length(module.slo) == 0 && length(module.registry_publisher) == 0 && length(module.gdpr_erasure) == 0
    error_message = "Nothing that locks, probes or alarms is created in the sandbox."
  }
}

run "the_default_profile_keeps_deletion_protection" {
  command = plan
  assert {
    condition     = module.security_foundation.cognito_deletion_protection == "ACTIVE" && !module.gateway_policy.force_destroy && !module.memory_s3vectors.force_destroy && module.security_foundation.kms_deletion_window_days == 30
    error_message = "Protection is on unless the sandbox profile turns it off."
  }
}

run "the_key_window_must_be_one_that_kms_accepts" {
  command = plan
  variables {
    kms_deletion_window_days = 6
  }
  expect_failures = [var.kms_deletion_window_days]
}

run "org_scp_when_enabled" {
  command = apply

  variables {
    enable_org_scps = true
    scp_target_ids  = ["ou-abcd-12345678"]
  }

  assert {
    condition     = length(module.org_scps) == 1
    error_message = "enable_org_scps creates the SCP module."
  }
  assert {
    condition     = module.org_scps[0].policy_mode_guard_arn == null
    error_message = "The policy-mode guard needs an admin principal."
  }
}

run "org_scps_with_the_policy_mode_guard" {
  command = apply
  variables {
    enable_org_scps            = true
    scp_target_ids             = ["ou-abcd-12345678"]
    policy_admin_principal_arn = "arn:aws:iam::111122223333:role/shield-deployer"
    alert_on_policy_changes    = true
    create_audit_trail         = true
  }
  assert {
    condition     = module.org_scps[0].policy_mode_guard_arn != null
    error_message = "The guard SCP is created for the named admin principal."
  }
  assert {
    condition     = module.security_foundation.policy_change_rule_arn != null
    error_message = "Policy changes alert, with the trail that delivers the CloudTrail events."
  }
}

run "the_policy_change_alert_warns_without_a_trail" {
  command = plan
  variables {
    alert_on_policy_changes = true
    create_audit_trail      = false
  }
  expect_failures = [check.policy_change_alert_needs_a_trail]
}

run "creates_the_interceptor_lambdas_with_adot_and_gives_their_arns_to_the_gateways" {
  command = apply
  variables {
    create_lambdas                  = true
    lambda_package_dir              = "./modules/lambdas/tests/fixtures/package"
    adot_layer_arn                  = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1"
    request_interceptor_lambda_arn  = null
    response_interceptor_lambda_arn = null
  }
  assert {
    condition     = length(module.lambdas) == 1 && output.interceptor_lambdas.tracing.adot && output.interceptor_lambdas.names.request == "shield-request-pipeline"
    error_message = "The interceptor Lambdas are created here, with ADOT."
  }
  assert {
    condition     = module.gateway_policy.mcp_gateway_arn != null
    error_message = "The Gateway is built from the function ARNs of the lambdas module."
  }
  assert {
    condition     = module.lambdas[0].tenant_claim_function_arn != null
    error_message = "The tenant claim trigger is created with the interceptors and attached to the user pool."
  }
}

run "needs_the_arns_when_the_lambdas_are_not_created_here" {
  command = plan
  variables {
    create_lambdas                  = false
    request_interceptor_lambda_arn  = null
    response_interceptor_lambda_arn = null
  }
  expect_failures = [var.request_interceptor_lambda_arn, var.response_interceptor_lambda_arn]
}

run "creates_hitl_mcp_tools_and_the_publisher_and_wires_them_into_the_gateway_and_the_registry" {
  command = apply
  variables {
    create_hitl               = true
    create_mcp_tools          = true
    create_registry_publisher = true
    registry_manifest_kid     = "shield-card-2026"
    lambda_package_dir        = "./modules/lambdas/tests/fixtures/package"
    hitl_state_machine_arn    = null
    mcp_lambda_targets        = {}
  }
  assert {
    condition     = output.hitl != null && output.hitl.approvals_table_name == "shield-approvals" && startswith(output.hitl.state_machine_arn, "arn:aws:states:")
    error_message = "The approval workflow is created and exported."
  }
  assert {
    condition     = toset(keys(local.mcp_lambda_targets)) == toset(["customer-db", "finance-tools", "policy-auditor", "private-repo", "public-issue"])
    error_message = "One Gateway target for each schema that the tools Lambda serves; triage-tools and memory-forensics are pin-only."
  }
  assert {
    condition     = alltrue([for t in values(local.mcp_lambda_targets) : t.lambda_arn == output.mcp_tools_lambda_arn])
    error_message = "All the targets point at the one tools Lambda."
  }
  assert {
    condition     = module.mcp_tools[0].guardrail_configured
    error_message = "The tools Lambda gets the guardrail for the claim compliance check."
  }
  assert {
    condition     = output.registry_manifest_bucket != null && module.registry_obs.publisher_rule_arn != null
    error_message = "The publisher exists and the registry module schedules it."
  }
}

run "creates_the_erasure_lambda_and_gives_it_the_guard_tables_the_memory_and_the_approvals" {
  command = apply
  variables {
    create_lambdas                  = true
    create_hitl                     = true
    create_gdpr_erasure             = true
    erasure_approvals_mode          = "keep"
    lambda_package_dir              = "./modules/lambdas/tests/fixtures/package"
    request_interceptor_lambda_arn  = null
    response_interceptor_lambda_arn = null
    hitl_state_machine_arn          = null
  }
  assert {
    condition     = output.gdpr_erasure != null && startswith(output.gdpr_erasure.function_arn, "arn:aws:lambda:") && output.gdpr_erasure.audit_table_name == "shield-erasure-audit"
    error_message = "The erasure Lambda and its audit table are created and exported."
  }
  assert {
    condition     = module.gdpr_erasure[0].invoke_policy_json != null
    error_message = "The policy that lets an operator role start a request is exported."
  }
}
run "erasure_is_off_by_default" {
  command = plan
  assert {
    condition     = length(module.gdpr_erasure) == 0 && output.gdpr_erasure == null
    error_message = "Nothing that erases is created unless asked for."
  }
}
run "erasure_without_the_guard_tables_is_refused" {
  command = plan
  variables {
    create_gdpr_erasure = true
    create_lambdas      = false
  }
  expect_failures = [var.create_gdpr_erasure]
}
run "creates_the_audit_trail_when_asked_and_not_before" {
  command = apply
  variables {
    create_audit_trail          = true
    audit_object_lock_mode      = "COMPLIANCE"
    audit_retention_days        = 120
    audit_bypass_principal_arns = []
  }
  assert {
    condition     = output.audit_trail != null && output.audit_trail.trail_name == "shield-audit" && startswith(output.audit_trail.kms_key_arn, "arn:aws:kms:")
    error_message = "The trail, its bucket and its own key are created and exported."
  }
}
run "the_audit_trail_is_off_by_default" {
  command = plan
  assert {
    condition     = length(module.audit_trail) == 0 && output.audit_trail == null
    error_message = "Nothing that records or locks is created unless asked for."
  }
}
run "log_retention_must_be_a_value_cloudwatch_accepts" {
  command = plan
  variables {
    log_retention_days = 8
  }
  expect_failures = [var.log_retention_days]
}
run "creates_the_canary_when_asked_and_not_before" {
  command = apply
  variables {
    create_canary       = true
    canary_package_file = "./modules/canary/tests/fixtures/gateway-canary.zip"
  }
  assert {
    condition     = output.canary != null && output.canary.canary_name == "shield-gw-canary" && output.canary.alarm_name == "shield-canary-failure"
    error_message = "The canary, its alarm and its dashboard are created and exported."
  }
}
run "the_canary_is_off_by_default" {
  command = plan
  assert {
    condition     = length(module.canary) == 0 && output.canary == null
    error_message = "Nothing that probes the Gateway is created unless asked for."
  }
}
run "the_user_pool_requires_mfa_unless_the_adopter_says_otherwise" {
  command = plan
  variables {
    cognito_mfa_configuration = "OFF"
  }
  expect_failures = [var.cognito_mfa_configuration]
}
run "tools_without_approvals_are_refused" {
  command = plan
  variables {
    create_mcp_tools   = true
    create_hitl        = false
    lambda_package_dir = "./modules/lambdas/tests/fixtures/package"
  }
  expect_failures = [var.create_mcp_tools]
}

run "publisher_without_a_key_id_is_refused" {
  command = plan
  variables {
    create_registry_publisher = true
    registry_manifest_kid     = null
    lambda_package_dir        = "./modules/lambdas/tests/fixtures/package"
  }
  expect_failures = [var.registry_manifest_kid]
}

run "creates_the_slo_dashboard_and_alarms_by_default_and_lists_the_functions_that_exist" {
  command = apply
  variables {
    create_lambdas                  = true
    create_hitl                     = true
    create_mcp_tools                = true
    lambda_package_dir              = "./modules/lambdas/tests/fixtures/package"
    request_interceptor_lambda_arn  = null
    response_interceptor_lambda_arn = null
    hitl_state_machine_arn          = null
  }
  assert {
    condition     = output.slo != null && output.slo.dashboard == "shield-slo"
    error_message = "The SLO dashboard is created unless create_slo is false."
  }
  assert {
    condition     = length(module.slo[0].alarm_arns) == 3 && module.slo[0].error_budget_pct == 0.1
    error_message = "The module exports its alarms."
  }
}

run "slo_can_be_turned_off" {
  command = apply
  variables {
    create_slo = false
  }
  assert {
    condition     = output.slo == null && length(module.slo) == 0
    error_message = "create_slo = false creates nothing."
  }
}