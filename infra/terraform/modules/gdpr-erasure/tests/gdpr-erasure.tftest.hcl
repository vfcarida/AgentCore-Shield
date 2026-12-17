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
    defaults = { arn = "arn:aws:iam::111122223333:role/shield-gdpr-erasure" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:/aws/lambda/shield-gdpr-erasure" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-erasure-audit" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-gdpr-erasure" }
  }
}

variables {
  name_prefix         = "shield"
  package_dir         = "../lambdas/tests/fixtures/package"
  kms_key_arn         = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  memory_id           = "shield_memory-abc1234567"
  memory_arn          = "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/shield_memory-abc1234567"
  baseline_table_name = "shield-memory-baseline"
  baseline_table_arn  = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-memory-baseline"
  rate_table_name     = "shield-memory-write-rate"
  rate_table_arn      = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-memory-write-rate"
}

run "audit_table_is_kept_encrypted_and_protected" {
  command = apply
  assert {
    condition     = aws_dynamodb_table.audit.name == "shield-erasure-audit" && aws_dynamodb_table.audit.hash_key == "requestId"
    error_message = "The audit table is keyed by the request ID, which the code reads."
  }
  assert {
    condition     = aws_dynamodb_table.audit.deletion_protection_enabled && aws_dynamodb_table.audit.point_in_time_recovery[0].enabled && aws_dynamodb_table.audit.server_side_encryption[0].kms_key_arn == var.kms_key_arn
    error_message = "The audit is the proof that a request was met: it is protected and uses the project key. It has no TTL."
  }
  assert {
    condition     = length(aws_dynamodb_table.audit.ttl) == 0
    error_message = "The audit record is not expired by TTL."
  }
}

run "function_settings_are_the_ones_the_handler_reads" {
  command = apply
  assert {
    condition     = module.erase.environment.MEMORY_ID == var.memory_id && module.erase.environment.BASELINE_TABLE == "shield-memory-baseline" && module.erase.environment.RATE_TABLE == "shield-memory-write-rate" && module.erase.environment.AUDIT_TABLE == "shield-erasure-audit"
    error_message = "MEMORY_ID, BASELINE_TABLE, RATE_TABLE and AUDIT_TABLE are required by shield_erasure.handler."
  }
  assert {
    condition     = module.erase.environment.APPROVALS_MODE == "anonymize" && module.erase.environment.NAMESPACE_TEMPLATE == "/tenants/{tenantId}/actors/{actorId}/" && !contains(keys(module.erase.environment), "APPROVALS_TABLE")
    error_message = "Without the approval workflow there is no approvals table setting, and the defaults are anonymize and the guard's namespace template."
  }
}

run "role_names_each_table_and_the_one_memory" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.erase.statement : s if s.sid == "Baseline"][0].actions == toset(["dynamodb:DeleteItem", "dynamodb:GetItem"]) && [for s in data.aws_iam_policy_document.erase.statement : s if s.sid == "Baseline"][0].resources == toset([var.baseline_table_arn])
    error_message = "The baseline table: delete and the check afterwards, on that table only."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.erase.statement : s if s.sid == "Memory"][0].resources == toset([var.memory_arn]) && !contains([for s in data.aws_iam_policy_document.erase.statement : s if s.sid == "Memory"][0].actions, "bedrock-agentcore:*")
    error_message = "The Memory statement names the one Memory and the five operations, no wildcard."
  }
  assert {
    condition     = length([for s in data.aws_iam_policy_document.erase.statement : s if s.sid == "Approvals"]) == 0
    error_message = "No approvals statement without an approvals table."
  }
  assert {
    condition     = alltrue([for s in data.aws_iam_policy_document.erase.statement : !contains(s.resources, "*")])
    error_message = "No statement uses a wildcard resource."
  }
}

run "with_the_approval_workflow_the_role_may_scan_and_update_it" {
  command = apply
  variables {
    approvals_table_name = "shield-approvals"
    approvals_table_arn  = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-approvals"
  }
  assert {
    condition     = module.erase.environment.APPROVALS_TABLE == "shield-approvals"
    error_message = "The handler needs APPROVALS_TABLE to anonymize approvals."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.erase.statement : s if s.sid == "Approvals"][0].actions == toset(["dynamodb:Scan", "dynamodb:UpdateItem"])
    error_message = "Approvals: find the person's items and replace the identifier. It cannot delete them."
  }
}

run "an_approvals_name_without_an_arn_is_refused" {
  command = plan
  variables {
    approvals_table_name = "shield-approvals"
  }
  expect_failures = [check.approvals_table_has_a_name_and_an_arn_or_neither]
}

run "only_the_invoke_permission_for_this_function_is_handed_out" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.invoke.statement : s][0].actions == toset(["lambda:InvokeFunction"]) && [for s in data.aws_iam_policy_document.invoke.statement : s][0].resources == toset([module.erase.arn])
    error_message = "The operator policy starts a request and does nothing else."
  }
}

run "a_build_for_another_architecture_is_flagged" {
  command = plan
  variables {
    architecture = "x86_64"
  }
  expect_failures = [check.package_matches_the_build]
}

run "an_unknown_approvals_mode_is_refused" {
  command = plan
  variables {
    approvals_mode = "delete"
  }
  expect_failures = [var.approvals_mode]
}
