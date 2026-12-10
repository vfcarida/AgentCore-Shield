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
  mock_resource "aws_cloudwatch_metric_alarm" {
    defaults = { arn = "arn:aws:cloudwatch:us-east-1:111122223333:alarm:shield-x" }
  }
  mock_resource "aws_cognito_user_pool" {
    defaults = {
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
    defaults = { gateway_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-gw-abc123" }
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
    "finance-tools" = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-finance-tools" }
    "customer-db"   = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-customer-db" }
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
}

run "wires_all_modules" {
  command = apply

  assert {
    condition     = length(output.policy_names["definition.cedar"]) == 19 && length(output.policy_names["definition.policy"]) == 5
    error_message = "All 12 control-library statements are loaded (7 Cedar, 5 Guardrails/Dogwood)."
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