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
  mock_resource "aws_cloudwatch_event_rule" {
    defaults = { arn = "arn:aws:events:us-east-1:111122223333:rule/shield-registry-publisher" }
  }
}

mock_provider "awscc" {
  mock_resource "awscc_agentregistry_registry" {
    defaults = { registry_arn = "arn:aws:agent-registry:us-east-1:111122223333:registry/abcdefghij" }
  }
}

variables {
  name_prefix = "shield"
  kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  persona_principals = {
    Admin     = ["arn:aws:iam::111122223333:role/platform-admin"]
    Publisher = ["arn:aws:iam::111122223333:role/ci-publisher"]
    Curator   = ["arn:aws:iam::111122223333:role/security-reviewer"]
    Consumer  = ["arn:aws:iam::111122223333:role/agent-runtime"]
  }
  publisher_lambda_arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-registry-publisher"
}

run "manual_approval_and_four_personas" {
  command = apply

  assert {
    condition     = length(awscc_agentregistry_registry.this.approval_configuration.auto_approval_rules) == 0 && awscc_agentregistry_registry.this.authorizer_type == "AWS_IAM"
    error_message = "Records need a Curator: no auto-approval rules."
  }
  assert {
    condition     = toset(keys(aws_iam_role.persona)) == toset(["Admin", "Publisher", "Curator", "Consumer"])
    error_message = "One role per persona."
  }
  assert {
    condition     = contains(local.personas["Publisher"].deny, "agent-registry:UpdateRegistryRecordStatus") && !contains(local.personas["Publisher"].allow, "agent-registry:UpdateRegistryRecordStatus")
    error_message = "A Publisher can never approve records."
  }
  assert {
    condition     = aws_lambda_permission.publisher[0].source_arn == aws_cloudwatch_event_rule.publisher[0].arn
    error_message = "Only the publisher schedule may invoke the publisher Lambda."
  }
}

run "one_persona_per_principal" {
  command = plan

  variables {
    persona_principals = {
      Publisher = ["arn:aws:iam::111122223333:role/dev"]
      Curator   = ["arn:aws:iam::111122223333:role/dev"]
    }
  }

  expect_failures = [var.persona_principals]
}

run "no_wildcard_principals" {
  command = plan

  variables {
    persona_principals = { Consumer = ["arn:aws:iam::111122223333:root"] }
  }

  expect_failures = [var.persona_principals]
}
