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
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/shield-rt" }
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
}

variables {
  name_prefix         = "shield"
  kms_key_arn         = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  jwt_discovery_url   = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example/.well-known/openid-configuration"
  jwt_allowed_clients = ["exampleclientid"]
  runtimes = {
    supervisor = {
      container_uri   = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/supervisor-agui@sha256:0000000000000000000000000000000000000000000000000000000000000000"
      server_protocol = "AGUI"
      inbound_auth    = "jwt"
      invokes         = ["triage"]
    }
    triage = {
      container_uri   = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/triage-a2a:1.4.2"
      server_protocol = "A2A"
    }
  }
  extra_log_sources = {
    "gateway-mcp" = { arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-mcp-abc123" }
  }
}

run "pins_v2_and_session_lifetime" {
  command = apply

  assert {
    condition     = alltrue([for r in values(aws_bedrockagentcore_agent_runtime.this) : r.platform_version == "V2"])
    error_message = "platform_version must be V2."
  }
  assert {
    condition     = alltrue([for r in values(aws_bedrockagentcore_agent_runtime.this) : r.lifecycle_configuration[0].max_lifetime == 28800])
    error_message = "max_lifetime must be 28800 to avoid post-apply drift."
  }
  assert {
    condition     = alltrue([for r in values(aws_bedrockagentcore_agent_runtime.this) : r.network_configuration[0].network_mode == "PUBLIC"])
    error_message = "PUBLIC is the default network mode."
  }
  assert {
    condition     = length(aws_bedrockagentcore_agent_runtime.this["supervisor"].authorizer_configuration) == 1 && length(aws_bedrockagentcore_agent_runtime.this["triage"].authorizer_configuration) == 0
    error_message = "The Supervisor takes Cognito JWTs; the A2A specialist is SigV4 only."
  }
  assert {
    condition     = aws_bedrockagentcore_agent_runtime.this["supervisor"].protocol_configuration[0].server_protocol == "AGUI" && aws_bedrockagentcore_agent_runtime.this["triage"].protocol_configuration[0].server_protocol == "A2A"
    error_message = "Server protocols are AGUI and A2A."
  }
  assert {
    condition     = keys(aws_iam_role_policy.runtime_peers) == ["supervisor"]
    error_message = "Only runtimes with `invokes` get the peer policy."
  }
  assert {
    condition     = aws_bedrockagentcore_agent_runtime.this["triage"].environment_variables["SHIELD_SSM_PREFIX"] == "/agentcore-shield/triage"
    error_message = "SHIELD_SSM_PREFIX matches the runtime's SSM read scope."
  }
}

run "shares_one_delivery_policy" {
  command = apply

  assert {
    condition     = length(aws_cloudwatch_log_resource_policy.delivery) == 1
    error_message = "Exactly one CloudWatch Logs resource policy serves every delivery."
  }
  assert {
    condition     = toset(keys(aws_cloudwatch_log_delivery.logs)) == toset(["runtime-supervisor", "runtime-triage", "gateway-mcp"])
    error_message = "APPLICATION_LOGS are delivered for every runtime and extra source."
  }
  assert {
    condition     = toset(keys(aws_cloudwatch_log_delivery.traces)) == toset(["gateway-mcp"])
    error_message = "TRACES are delivered only for Gateway and Memory sources."
  }
}

run "private_vpc_mode" {
  command = apply

  variables {
    private_vpc = { subnet_ids = ["subnet-0123456789abcdef0"], security_group_ids = ["sg-0123456789abcdef0"] }
  }

  assert {
    condition     = alltrue([for r in values(aws_bedrockagentcore_agent_runtime.this) : r.network_configuration[0].network_mode == "VPC"])
    error_message = "private_vpc switches the runtimes to VPC mode."
  }
}

run "rejects_latest_tag" {
  command = plan

  variables {
    runtimes = {
      supervisor = {
        container_uri   = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/supervisor-agui:latest"
        server_protocol = "AGUI"
      }
    }
  }

  expect_failures = [var.runtimes]
}

run "rejects_untagged_image" {
  command = plan

  variables {
    runtimes = {
      supervisor = {
        container_uri   = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/supervisor-agui"
        server_protocol = "AGUI"
      }
    }
  }

  expect_failures = [var.runtimes]
}

run "rejects_oversized_environment" {
  command = plan

  variables {
    runtimes = {
      supervisor = {
        container_uri         = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/supervisor-agui:1.0.0"
        server_protocol       = "AGUI"
        environment_variables = { BIG = format("%5000s", "x") }
      }
    }
  }

  expect_failures = [var.runtimes]
}

run "rejects_other_lifetimes" {
  command = plan

  variables {
    max_lifetime_seconds = 3600
  }

  expect_failures = [var.max_lifetime_seconds]
}
run "vended_log_groups_are_encrypted_and_expire" {
  command = apply
  assert {
    condition     = length(aws_cloudwatch_log_group.vended) > 0
    error_message = "Every runtime and extra log source has a vended log group."
  }
  assert {
    condition     = alltrue([for g in values(aws_cloudwatch_log_group.vended) : g.retention_in_days == var.log_retention_days && g.retention_in_days > 0])
    error_message = "Log groups expire after log_retention_days; a zero would keep logs forever."
  }
  assert {
    condition     = alltrue([for g in values(aws_cloudwatch_log_group.vended) : g.kms_key_id == var.kms_key_arn])
    error_message = "Log groups are encrypted with the project KMS key."
  }
}