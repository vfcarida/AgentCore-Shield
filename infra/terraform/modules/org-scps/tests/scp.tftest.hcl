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
