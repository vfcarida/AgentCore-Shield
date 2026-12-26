# Offline tests with mock providers (no AWS credentials): `terraform test` in this directory.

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
  mock_resource "aws_bedrockagentcore_gateway" {
    defaults = { gateway_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-mcp-abc123" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/shield-gateway" }
  }
  mock_resource "aws_bedrockagentcore_policy_engine" {
    defaults = {
      policy_engine_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:policy-engine/shield_policies-abcde12345"
      policy_engine_id  = "shield_policies-abcde12345"
    }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::shield-tool-schemas-111122223333-us-east-1" }
  }
}

mock_provider "awscc" {}

variables {
  name_prefix                     = "shield"
  control_library_dir             = "../../../../control-library"
  kms_key_arn                     = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  jwt_discovery_url               = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example/.well-known/openid-configuration"
  jwt_allowed_clients             = ["exampleclientid"]
  request_interceptor_lambda_arn  = "arn:aws:lambda:us-east-1:111122223333:function:shield-request-pipeline"
  response_interceptor_lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-response-pii-scrubber"
  hitl_state_machine_arn          = "arn:aws:states:us-east-1:111122223333:stateMachine:high-value-disbursement-hitl"
  mcp_lambda_targets = {
    "finance-tools" = {
      lambda_arn       = "arn:aws:lambda:us-east-1:111122223333:function:shield-finance-tools"
      tool_schema_file = "../../../../tools/mcp-lambdas/schemas/finance-tools.json"
    }
  }
  runtime_targets = {
    triage = { runtime_arn = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/shield_triage-AbC123" }
  }
}

run "segregates_gateways_and_enforces_policies" {
  command = apply

  assert {
    condition     = aws_bedrockagentcore_gateway.mcp.protocol_type == "MCP"
    error_message = "The MCP Gateway must set protocol_type = MCP."
  }
  assert {
    condition     = alltrue([for t in values(aws_bedrockagentcore_gateway_target.lambda) : t.gateway_identifier == aws_bedrockagentcore_gateway.mcp.gateway_id])
    error_message = "MCP Lambda targets belong to the MCP Gateway."
  }
  assert {
    condition     = alltrue([for t in values(aws_bedrockagentcore_gateway_target.runtime) : t.gateway_identifier == aws_bedrockagentcore_gateway.http[0].gateway_id])
    error_message = "Runtime targets belong to the HTTP Gateway only."
  }
  assert {
    condition     = length([for t in values(aws_bedrockagentcore_gateway_target.runtime) : t if length(t.target_configuration[0].mcp) > 0]) == 0
    error_message = "Runtime targets must not use an MCP target configuration."
  }
  assert {
    condition     = aws_bedrockagentcore_gateway.mcp.policy_engine_configuration[0].mode == "ENFORCE" && aws_bedrockagentcore_gateway.http[0].policy_engine_configuration[0].mode == "ENFORCE"
    error_message = "Both Gateways use the policy engine in ENFORCE mode."
  }
  assert {
    condition     = toset(flatten([for i in aws_bedrockagentcore_gateway.mcp.interceptor_configuration : tolist(i.interception_points)])) == toset(["REQUEST", "RESPONSE"])
    error_message = "The MCP Gateway has one REQUEST and one RESPONSE interceptor."
  }
  assert {
    condition     = aws_bedrockagentcore_gateway.mcp.protocol_configuration[0].mcp[0].session_configuration[0].session_timeout_in_seconds == 28800
    error_message = "MCP sessions last 28800 s, like the Runtime max_lifetime."
  }
}

run "loads_every_statement_with_the_right_provider" {
  command = apply

  # Every target that the tools Lambda serves. triage-tools and memory-forensics are pin-only (no target), so their
  # statements are not created: the engine refuses an unknown action.
  variables {
    mcp_lambda_targets = {
      for t in ["finance-tools", "customer-db", "policy-auditor", "public-issue", "private-repo"] : t => {
        lambda_arn       = "arn:aws:lambda:us-east-1:111122223333:function:shield-mcp-tools"
        tool_schema_file = "../../../../tools/mcp-lambdas/schemas/${t}.json"
      }
    }
  }

  assert {
    condition = toset(keys(aws_bedrockagentcore_policy.cedar)) == toset([
      "refund_permit_under_threshold", "refund_forbid_over_threshold_without_hitl", "refund_permit_over_threshold_with_hitl",
      "policy_auditor_role_permit",
      "hitl_start_execution_permit", "hitl_describe_execution_permit",
      "public_issue_read_permit", "private_repo_write_permit", "customer_db_read_permit",
      "finance_disburse_forbid_without_scope", "approve_claim_forbid_without_scope",
      "approve_claim_forbid_with_disburse_scope", "disburse_forbid_with_review_scope", "tenant_isolation_forbid_cross_tenant",
      "policy_auditor_check_claim_permit", "tenant_isolation_forbid_missing_tenant",
    ])
    error_message = "definition.cedar statements go to aws_bedrockagentcore_policy."
  }
  assert {
    condition = toset(keys(awscc_bedrockagentcore_policy.policy)) == toset([
      "mcp_input_forbid_prompt_injection", "disburse_permit_only_after_approval", "forbid_public_read_then_private_write",
    ])
    error_message = "definition.policy statements (Guardrails, Dogwood) go to awscc_bedrockagentcore_policy (hashicorp/aws#48648)."
  }
  assert {
    condition     = alltrue([for k, p in awscc_bedrockagentcore_policy.policy : p.enforcement_mode == "ACTIVE" && p.validation_mode == (k == "mcp_input_forbid_prompt_injection" ? "IGNORE_ALL_FINDINGS" : "FAIL_ON_ANY_FINDINGS")])
    error_message = "definition.policy statements are ACTIVE; the guardrail forbid uses IGNORE_ALL_FINDINGS (AWS guidance), Dogwood FAIL_ON_ANY_FINDINGS."
  }
  assert {
    condition     = alltrue([for p in values(aws_bedrockagentcore_policy.cedar) : p.validation_mode == "FAIL_ON_ANY_FINDINGS"])
    error_message = "definition.cedar statements use FAIL_ON_ANY_FINDINGS."
  }
  assert {
    condition     = alltrue([for p in values(aws_bedrockagentcore_policy.cedar) : strcontains(p.definition[0].cedar[0].statement, "gateway/shield-mcp-abc123") && !strcontains(p.definition[0].cedar[0].statement, "<<")])
    error_message = "Cedar statements are rendered with the MCP Gateway ARN."
  }
  assert {
    condition     = length([for p in values(awscc_bedrockagentcore_policy.policy) : p if strcontains(p.definition.policy.statement, "when guardrails") || strcontains(p.definition.policy.statement, "when temporal")]) == 3
    error_message = "The Guardrails and Dogwood clauses are carried in definition.policy."
  }
}

run "statements_for_tools_without_a_target_are_not_created" {
  command = apply
  assert {
    condition     = !contains(keys(aws_bedrockagentcore_policy.cedar), "policy_auditor_role_permit") && contains(keys(aws_bedrockagentcore_policy.cedar), "refund_permit_under_threshold")
    error_message = "With only finance-tools as a target, a statement naming a policy-auditor action is not created."
  }
}

# A forbid for a list of tools is cut to the tools that have a target. It is not dropped whole: that would take the
# tenant check off the tools that are deployed (review of the live-run PR).
run "a_forbid_for_a_list_of_tools_keeps_the_tools_that_exist" {
  command = apply
  assert {
    condition = (
      contains(keys(aws_bedrockagentcore_policy.cedar), "tenant_isolation_forbid_cross_tenant") &&
      contains(keys(aws_bedrockagentcore_policy.cedar), "tenant_isolation_forbid_missing_tenant")
    )
    error_message = "The two tenant forbids exist with a partial set of targets."
  }
  assert {
    condition = alltrue([
      for name in ["tenant_isolation_forbid_cross_tenant", "tenant_isolation_forbid_missing_tenant"] :
      length(regexall("AgentCore::Action::\"[^\"]+\"", aws_bedrockagentcore_policy.cedar[name].definition[0].cedar[0].statement)) == 2
    ])
    error_message = "With finance-tools as the only tenant-scoped target, each tenant forbid names its two actions and no other."
  }
  assert {
    condition = alltrue([
      for name in ["tenant_isolation_forbid_cross_tenant", "tenant_isolation_forbid_missing_tenant"] :
      !strcontains(aws_bedrockagentcore_policy.cedar[name].definition[0].cedar[0].statement, "private-repo___write")
    ])
    error_message = "An action without a target is not in the list."
  }
}

# Nothing to guard: no tenant-scoped tool has a target, so the list forbids are not created (and no empty list is rendered).
run "a_forbid_for_a_list_of_tools_is_skipped_when_none_exists" {
  command = apply
  variables {
    mcp_lambda_targets = {
      "public-issue" = { lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-tools", tool_schema_file = "../../../../tools/mcp-lambdas/schemas/public-issue.json" }
    }
  }
  assert {
    condition     = !contains(keys(aws_bedrockagentcore_policy.cedar), "tenant_isolation_forbid_cross_tenant") && !contains(keys(aws_bedrockagentcore_policy.cedar), "tenant_isolation_forbid_missing_tenant")
    error_message = "No tenant-scoped tool is deployed, so there is nothing for the tenant forbids to guard."
  }
  assert {
    condition     = alltrue([for k, p in aws_bedrockagentcore_policy.cedar : !strcontains(p.definition[0].cedar[0].statement, "action in []")])
    error_message = "No statement has an empty action list."
  }
}

# Only the guardrail forbid named in ignore_findings_statements may use IGNORE_ALL_FINDINGS.
run "only_the_prompt_injection_forbid_ignores_findings" {
  command = apply
  assert {
    condition     = alltrue([for k, p in awscc_bedrockagentcore_policy.policy : p.validation_mode == "FAIL_ON_ANY_FINDINGS" || k == "mcp_input_forbid_prompt_injection"])
    error_message = "IGNORE_ALL_FINDINGS is for the prompt-injection guardrail forbid only."
  }
}

run "hitl_connector_exposes_only_start_and_describe" {
  command = apply

  assert {
    condition     = aws_bedrockagentcore_gateway_target.hitl[0].target_configuration[0].mcp[0].connector[0].source[0].connector_id == "states"
    error_message = "The HITL target uses the Step Functions connector."
  }
  assert {
    condition = (
      toset(aws_bedrockagentcore_gateway_target.hitl[0].target_configuration[0].mcp[0].connector[0].enabled) == toset(["StartExecution", "DescribeExecution"]) &&
      length(aws_bedrockagentcore_gateway_target.hitl[0].target_configuration[0].mcp[0].connector[0].enabled) == 2
    )
    error_message = "Only StartExecution and DescribeExecution are enabled; task tokens never reach an agent."
  }
  assert {
    condition     = jsondecode(aws_bedrockagentcore_gateway_target.hitl[0].target_configuration[0].mcp[0].connector[0].configuration[0].parameter_values).stateMachineArn == var.hitl_state_machine_arn
    error_message = "StartExecution is pinned to the configured state machine."
  }
}

run "rejects_wildcard_state_machine" {
  command = plan

  variables {
    hitl_state_machine_arn = "arn:aws:states:us-east-1:111122223333:stateMachine:*"
  }

  expect_failures = [var.hitl_state_machine_arn]
}

run "rejects_empty_allowed_clients" {
  command = plan

  variables {
    jwt_allowed_clients = []
  }

  expect_failures = [var.jwt_allowed_clients]
}
run "tool_schema_bucket_is_encrypted_private_and_versioned" {
  command = apply
  assert {
    condition = (
      tolist(aws_s3_bucket_server_side_encryption_configuration.tool_schemas.rule)[0].apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" &&
      tolist(aws_s3_bucket_server_side_encryption_configuration.tool_schemas.rule)[0].apply_server_side_encryption_by_default[0].kms_master_key_id == var.kms_key_arn
    )
    error_message = "The tool schema bucket is encrypted with the project KMS key."
  }
  assert {
    condition = (
      aws_s3_bucket_public_access_block.tool_schemas.block_public_acls &&
      aws_s3_bucket_public_access_block.tool_schemas.block_public_policy &&
      aws_s3_bucket_public_access_block.tool_schemas.ignore_public_acls &&
      aws_s3_bucket_public_access_block.tool_schemas.restrict_public_buckets
    )
    error_message = "The tool schema bucket blocks all public access."
  }
  assert {
    condition     = aws_s3_bucket_versioning.tool_schemas.versioning_configuration[0].status == "Enabled" && !aws_s3_bucket.tool_schemas.force_destroy
    error_message = "The pinned schemas are versioned and the bucket cannot be force-destroyed."
  }
}
run "cedar_statements_have_an_id_annotation_and_a_closed_permit_or_forbid_head" {
  command = apply
  assert {
    condition     = alltrue([for p in values(aws_bedrockagentcore_policy.cedar) : can(regex("(?s)@id\\(\"[a-z0-9-]+\"\\)\\s*(permit|forbid)\\s*\\(", p.definition[0].cedar[0].statement))])
    error_message = "Each rendered Cedar statement starts with an @id annotation and a permit or forbid head. This is a shape check; the parser check is scripts/kiro-hooks/validate_controls.py."
  }
  assert {
    condition     = alltrue([for p in values(aws_bedrockagentcore_policy.cedar) : endswith(trimspace(p.definition[0].cedar[0].statement), ";")])
    error_message = "Each rendered Cedar statement ends with a semicolon."
  }
}