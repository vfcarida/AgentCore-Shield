# Offline tests with mock providers: `terraform test` in this directory.

mock_provider "aws" {}

variables {
  name_prefix                    = "shield"
  control_library_dir            = "../../../../control-library"
  approved_mcp_service_principal = "aws-mcp.amazonaws.com"
  target_ids                     = ["ou-abcd-12345678"]
}

run "renders_the_control_library_scp" {
  command = apply

  assert {
    condition     = jsondecode(aws_organizations_policy.mcp_governance.content).Statement[0].Condition.StringNotEquals["aws:CalledViaAWSMCP"] == "aws-mcp.amazonaws.com"
    error_message = "The SCP denies every AWS MCP service except the approved one."
  }
  assert {
    condition     = jsondecode(aws_organizations_policy.mcp_governance.content).Statement[0].Condition.Null["aws:CalledViaAWSMCP"] == "false"
    error_message = "Direct calls (no MCP service) are not affected."
  }
  assert {
    condition     = aws_organizations_policy.mcp_governance.type == "SERVICE_CONTROL_POLICY" && length(aws_organizations_policy_attachment.mcp_governance) == 1
    error_message = "The SCP is attached to the given targets."
  }
}

run "rejects_bad_principal" {
  command = plan

  variables {
    approved_mcp_service_principal = "*"
  }

  expect_failures = [var.approved_mcp_service_principal]
}

run "rejects_bad_target" {
  command = plan

  variables {
    target_ids = ["not-a-target"]
  }

  expect_failures = [var.target_ids]
}

run "no_policy_mode_guard_unless_an_admin_principal_is_named" {
  command = plan
  assert {
    condition     = length(aws_organizations_policy.policy_mode_guard) == 0 && length(aws_organizations_policy_attachment.policy_mode_guard) == 0
    error_message = "The guard is opt-in: a wrong admin principal would lock every deployer out."
  }
}

run "the_policy_mode_guard_denies_gateway_and_policy_changes_to_everyone_but_the_admin" {
  command = apply
  variables {
    policy_admin_principal_arn = "arn:aws:iam::*:role/shield-deployer"
  }
  assert {
    condition     = jsondecode(aws_organizations_policy.policy_mode_guard[0].content).Statement[0].Condition.ArnNotLike["aws:PrincipalArn"] == "arn:aws:iam::*:role/shield-deployer"
    error_message = "Only the admin principal is exempt."
  }
  assert {
    condition     = contains(jsondecode(aws_organizations_policy.policy_mode_guard[0].content).Statement[0].Action, "bedrock-agentcore:UpdateGateway") && jsondecode(aws_organizations_policy.policy_mode_guard[0].content).Statement[0].Effect == "Deny"
    error_message = "UpdateGateway (the call that can switch ENFORCE to LOG_ONLY) is denied."
  }
  assert {
    condition     = length(aws_organizations_policy_attachment.policy_mode_guard) == 1
    error_message = "The guard is attached to the same targets as the MCP SCP."
  }
}

run "rejects_an_admin_principal_that_is_not_an_iam_arn" {
  command = plan
  variables {
    policy_admin_principal_arn = "*"
  }
  expect_failures = [var.policy_admin_principal_arn]
}
