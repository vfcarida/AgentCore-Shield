# Offline tests with mock providers: `terraform test` in this directory.

mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_resource "aws_bedrock_guardrail" {
    defaults = { guardrail_arn = "arn:aws:bedrock:us-east-1:111122223333:guardrail/abcdefghij34" }
  }
}

mock_provider "awscc" {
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
}

variables {
  name_prefix         = "shield"
  control_library_dir = "../../../../control-library"
  kms_key_arn         = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
}

run "maps_control_library_to_guardrail_and_ar" {
  command = apply

  assert {
    condition     = output.guardrail_provider == "awscc"
    error_message = "With Automated Reasoning the Guardrail is created through awscc."
  }
  assert {
    condition     = alltrue([for id in values(output.automated_reasoning_rule_ids) : can(regex("^[A-Z][0-9A-Z]{11}$", id))])
    error_message = "Rule ids must match the service pattern [A-Z][0-9A-Z]{11}."
  }
  assert {
    condition     = length(output.automated_reasoning_rule_ids) == 5 && output.automated_reasoning_rule_ids["R1-not-above-order-total"] == "R${upper(substr(sha256("R1-not-above-order-total"), 0, 11))}"
    error_message = "Rule ids are R + 11 uppercase hex characters of SHA-256(control id)."
  }
  assert {
    condition = (
      length(awscc_bedrock_guardrail.this[0].automated_reasoning_policy_config.policies) == 1 &&
      awscc_bedrock_guardrail.this[0].automated_reasoning_policy_config.policies[0] == output.automated_reasoning_policy_version_arn &&
      endswith(output.automated_reasoning_policy_version_arn, ":1")
    )
    error_message = "The Guardrail attaches the immutable policy version."
  }
  assert {
    condition     = length(awscc_bedrock_guardrail.this[0].sensitive_information_policy_config.regexes_config) == 2 && awscc_bedrock_guardrail.this[0].content_policy_config.filters_config[0].type == "PROMPT_ATTACK"
    error_message = "Filters and regexes come from bedrock-guardrail-config.json."
  }
}

run "without_ar_uses_aws_guardrail" {
  command = apply

  variables {
    create_automated_reasoning_policy = false
  }

  assert {
    condition     = output.guardrail_provider == "aws" && length(aws_bedrock_guardrail.this) == 1 && output.automated_reasoning_policy_version_arn == null
    error_message = "Without Automated Reasoning the aws Guardrail resource is used."
  }
}

run "refuses_regions_without_automated_reasoning" {
  command = plan

  override_data {
    target = data.aws_region.current
    values = { region = "sa-east-1" }
  }

  expect_failures = [awscc_bedrock_automated_reasoning_policy.refund]
}
