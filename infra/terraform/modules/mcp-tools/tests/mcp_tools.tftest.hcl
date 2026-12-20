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
    defaults = { arn = "arn:aws:iam::111122223333:role/shield-fn" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/shield-x" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-x" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-mcp-tools" }
  }
}

variables {
  name_prefix          = "shield"
  package_dir          = "../lambdas/tests/fixtures/package"
  kms_key_arn          = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  approvals_table_name = "shield-approvals"
  approvals_table_arn  = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-approvals"
}

run "five_encrypted_tables_with_the_keys_the_code_uses" {
  command = apply
  assert {
    condition     = length(aws_dynamodb_table.tool) == 5 && aws_dynamodb_table.tool["customers"].hash_key == "customerId" && aws_dynamodb_table.tool["orders"].hash_key == "orderId" && aws_dynamodb_table.tool["claims"].hash_key == "claimId" && aws_dynamodb_table.tool["issues"].hash_key == "issueId" && aws_dynamodb_table.tool["repo"].hash_key == "repoPath"
    error_message = "The partition keys are the ones tools/mcp-lambdas/seed.py TABLE_KEYS defines."
  }
  assert {
    condition     = alltrue([for t in values(aws_dynamodb_table.tool) : t.billing_mode == "PAY_PER_REQUEST" && t.server_side_encryption[0].enabled && t.server_side_encryption[0].kms_key_arn == var.kms_key_arn && t.point_in_time_recovery[0].enabled])
    error_message = "On-demand billing, the project key and point-in-time recovery on every table."
  }
}

run "function_environment_names_every_table_and_the_approvals_table" {
  command = apply
  assert {
    condition = (
      module.function.environment["CUSTOMERS_TABLE"] == "shield-tools-customers" &&
      module.function.environment["ORDERS_TABLE"] == "shield-tools-orders" &&
      module.function.environment["CLAIMS_TABLE"] == "shield-tools-claims" &&
      module.function.environment["ISSUES_TABLE"] == "shield-tools-issues" &&
      module.function.environment["REPO_TABLE"] == "shield-tools-repo" &&
      module.function.environment["APPROVALS_TABLE"] == "shield-approvals"
    )
    error_message = "The handler reads six table names from the environment."
  }
  assert {
    condition     = !contains(keys(module.function.environment), "ADVERSARIAL_FIXTURES")
    error_message = "Adversarial fixtures are opt-in."
  }
}

run "role_is_least_privilege_by_table" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.tools.statement : s if s.sid == "ReadCustomersAndIssues"][0].actions == toset(["dynamodb:GetItem"])
    error_message = "Customers and issues are read-only."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.tools.statement : s if s.sid == "WriteRepoFiles"][0].actions == toset(["dynamodb:PutItem"])
    error_message = "The repository table is write-only."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.tools.statement : s if s.sid == "FindApprovalByTokenHash"][0].resources == toset(["${var.approvals_table_arn}/index/token-hash-index"])
    error_message = "The token lookup is limited to the token-hash index."
  }
  assert {
    condition     = alltrue([for s in data.aws_iam_policy_document.tools.statement : !contains(s.resources, "*") && !anytrue([for a in s.actions : endswith(a, "*")])])
    error_message = "No wildcard action or resource in the tool role."
  }
}

run "red_team_fixtures_and_adot_are_passed_on_when_asked" {
  command = apply
  variables {
    enable_adversarial_fixtures = true
    adot_layer_arn              = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1"
  }
  assert {
    condition     = module.function.environment["ADVERSARIAL_FIXTURES"] == "enabled" && module.function.environment["AWS_LAMBDA_EXEC_WRAPPER"] == "/opt/otel-instrument" && module.function.environment["OTEL_SERVICE_NAME"] == "shield-mcp-tools"
    error_message = "The red-team switch and the ADOT settings reach the function."
  }
}

run "the_compliance_check_gets_the_pinned_guardrail_and_only_that_one" {
  command = apply
  variables {
    guardrail_arn     = "arn:aws:bedrock:us-east-1:111122223333:guardrail/abcdefghij12"
    guardrail_version = "3"
  }
  assert {
    condition     = module.function.environment["GUARDRAIL_ID"] == var.guardrail_arn && module.function.environment["GUARDRAIL_VERSION"] == "3"
    error_message = "The handler reads the guardrail and its version from the environment."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.tools.statement : s if s.sid == "ApplyClaimGuardrail"][0].actions == toset(["bedrock:ApplyGuardrail"]) && [for s in data.aws_iam_policy_document.tools.statement : s if s.sid == "ApplyClaimGuardrail"][0].resources == toset([var.guardrail_arn])
    error_message = "ApplyGuardrail on the one guardrail."
  }
}

run "without_a_guardrail_the_check_is_not_configured" {
  command = apply
  assert {
    condition     = !contains(keys(module.function.environment), "GUARDRAIL_ID") && length([for s in data.aws_iam_policy_document.tools.statement : s if s.sid == "ApplyClaimGuardrail"]) == 0
    error_message = "No guardrail, no permission and no setting: the check answers 503."
  }
}

run "rejects_an_unknown_architecture" {
  command = plan
  variables {
    architecture = "mips"
  }
  expect_failures = [var.architecture]
}

run "warns_when_the_package_was_built_for_another_architecture" {
  command = plan
  variables {
    package_dir = "../lambdas/tests/fixtures/package-x86"
  }
  expect_failures = [check.package_matches_the_build]
}
