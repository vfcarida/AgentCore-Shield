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
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-approvals" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:shield-hitl-register" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-east-1:111122223333:shield-approvals" }
  }
  mock_resource "aws_apigatewayv2_api" {
    defaults = { execution_arn = "arn:aws:execute-api:us-east-1:111122223333:abc123", api_endpoint = "https://abc123.execute-api.us-east-1.amazonaws.com" }
  }
  mock_resource "aws_sfn_state_machine" {
    defaults = { arn = "arn:aws:states:us-east-1:111122223333:stateMachine:shield-high-value-disbursement-hitl" }
  }
}

variables {
  name_prefix         = "shield"
  package_dir         = "../lambdas/tests/fixtures/package"
  control_library_dir = "../../../../control-library"
  kms_key_arn         = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  approval_topic_arn  = "arn:aws:sns:us-east-1:111122223333:shield-approvals"
  jwt_issuer          = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE"
  jwt_audience        = ["example-client-id"]
}

run "approvals_table_has_the_two_indexes_the_code_queries" {
  command = apply
  assert {
    condition     = aws_dynamodb_table.approvals.hash_key == "approvalRequestId" && aws_dynamodb_table.approvals.deletion_protection_enabled && aws_dynamodb_table.approvals.point_in_time_recovery[0].enabled && aws_dynamodb_table.approvals.server_side_encryption[0].kms_key_arn == var.kms_key_arn
    error_message = "The approvals table keeps its data and uses the project key."
  }
  assert {
    condition     = toset([for g in aws_dynamodb_table.approvals.global_secondary_index : g.name]) == toset(["tenant-status-index", "token-hash-index"])
    error_message = "approvals_store.table_definition has exactly these two indexes."
  }
  assert {
    condition     = alltrue([for g in aws_dynamodb_table.approvals.global_secondary_index : g.projection_type == "INCLUDE" && !contains(g.non_key_attributes, "approvalToken") && !contains(g.non_key_attributes, "taskToken")])
    error_message = "No index projects a token."
  }
}

run "state_machine_is_the_rendered_workflow_with_error_only_logging" {
  command = apply
  assert {
    condition     = aws_sfn_state_machine.approval.type == "STANDARD" && aws_sfn_state_machine.approval.name == "shield-high-value-disbursement-hitl"
    error_message = "A STANDARD machine: it waits on a task token for hours."
  }
  assert {
    condition     = aws_sfn_state_machine.approval.logging_configuration[0].level == "ERROR" && aws_sfn_state_machine.approval.logging_configuration[0].include_execution_data == false
    error_message = "Execution data (amounts, subjects) stays out of the logs."
  }
  assert {
    condition     = !strcontains(aws_sfn_state_machine.approval.definition, "<<") && strcontains(aws_sfn_state_machine.approval.definition, "arn:aws:lambda:us-east-1:111122223333:function:shield-hitl-register") && strcontains(aws_sfn_state_machine.approval.definition, "shield-approvals")
    error_message = "Every catalog token is replaced: the register function ARN and the approvals table are in the definition."
  }
}

run "state_machine_role_trusts_only_this_machine" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.machine.statement : s if s.sid == "InvokeRegister"][0].resources == toset(["arn:aws:lambda:us-east-1:111122223333:function:shield-hitl-register"])
    error_message = "The machine may invoke the register function and no other."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.machine.statement : s if s.sid == "MarkExpired"][0].actions == toset(["dynamodb:UpdateItem"])
    error_message = "The machine only marks approvals expired."
  }
}

run "callback_may_answer_tasks_but_only_reads_and_updates_approvals" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.callback.statement : s if s.sid == "ReadAndDecideApprovals"][0].actions == toset(["dynamodb:GetItem", "dynamodb:UpdateItem"]) && [for s in data.aws_iam_policy_document.callback.statement : s if s.sid == "ListPendingApprovals"][0].resources == toset(["arn:aws:dynamodb:us-east-1:111122223333:table/shield-approvals/index/tenant-status-index"])
    error_message = "The callback cannot create approvals, and lists only through the tenant index."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.callback.statement : s if s.sid == "AnswerTheWaitingTask"][0].actions == toset(["states:SendTaskSuccess", "states:SendTaskFailure", "states:SendTaskHeartbeat"])
    error_message = "Only the SendTask actions have a wildcard resource (ADR 0001)."
  }
}

run "register_lambda_cannot_read_approvals" {
  command = apply
  assert {
    condition     = [for s in data.aws_iam_policy_document.register.statement : s if s.sid == "StoreApproval"][0].actions == toset(["dynamodb:PutItem"]) && [for s in data.aws_iam_policy_document.register.statement : s if s.sid == "NotifyApprovers"][0].resources == toset([var.approval_topic_arn])
    error_message = "The register function writes one item and publishes to one topic."
  }
  assert {
    condition     = module.register.environment["APPROVAL_TOPIC_ARN"] == var.approval_topic_arn && module.register.environment["APPROVALS_TABLE"] == "shield-approvals"
    error_message = "The register environment names the table and the topic."
  }
}

run "api_requires_the_jwt_and_the_approver_scope_on_every_route" {
  command = apply
  assert {
    condition     = aws_apigatewayv2_api.approvals.protocol_type == "HTTP" && toset(aws_apigatewayv2_authorizer.jwt.jwt_configuration[0].audience) == toset(var.jwt_audience) && aws_apigatewayv2_authorizer.jwt.jwt_configuration[0].issuer == var.jwt_issuer
    error_message = "A JWT authorizer with the issuer and audience given."
  }
  assert {
    condition     = length(aws_apigatewayv2_route.approvals) == 3 && alltrue([for r in values(aws_apigatewayv2_route.approvals) : r.authorization_type == "JWT" && r.authorization_scopes == toset(["agentcore-shield/hitl:approve"])])
    error_message = "Every route needs the JWT and the resource-server-prefixed approver scope. Cognito issues `agentcore-shield/hitl:approve`, never the bare name."
  }
  assert {
    condition     = module.callback.environment["TENANT_CLAIM"] == "tenant_id" && module.callback.environment["APPROVALS_TABLE"] == "shield-approvals"
    error_message = "The callback knows the tenant claim and the table."
  }
  assert {
    condition     = aws_lambda_permission.api.principal == "apigateway.amazonaws.com"
    error_message = "Only API Gateway may invoke the callback."
  }
}

run "the_callback_knows_the_approver_group" {
  command = apply
  assert {
    condition     = module.callback.environment["APPROVER_GROUP"] == "approvers"
    error_message = "The callback checks the Cognito group of the caller besides the scope."
  }
}

run "a_given_topic_is_used_as_it_is_and_no_topic_is_created" {
  command = apply
  assert {
    condition     = length(aws_sns_topic.approvals) == 0 && length(aws_sns_topic_subscription.approvers) == 0 && output.approval_topic_arn == var.approval_topic_arn
    error_message = "With approval_topic_arn the module creates no topic and no subscription."
  }
}

run "without_a_topic_the_module_creates_an_encrypted_one_of_its_own" {
  command = apply
  variables {
    approval_topic_arn = null
    approver_emails    = ["approver@example.com", "second@example.com"]
  }
  assert {
    condition     = aws_sns_topic.approvals[0].name == "shield-approvals" && aws_sns_topic.approvals[0].kms_master_key_id == var.kms_key_arn
    error_message = "A topic of its own, encrypted with the project key."
  }
  assert {
    condition     = module.register.environment["APPROVAL_TOPIC_ARN"] == "arn:aws:sns:us-east-1:111122223333:shield-approvals" && [for s in data.aws_iam_policy_document.register.statement : s if s.sid == "NotifyApprovers"][0].resources == toset(["arn:aws:sns:us-east-1:111122223333:shield-approvals"])
    error_message = "The register function publishes to that topic and no other."
  }
  assert {
    condition     = toset([for s in aws_sns_topic_subscription.approvers : s.endpoint]) == toset(["approver@example.com", "second@example.com"]) && alltrue([for s in aws_sns_topic_subscription.approvers : s.protocol == "email"])
    error_message = "One e-mail subscription for each approver."
  }
  assert {
    condition     = [for s in data.aws_iam_policy_document.approvals_topic[0].statement : s.effect if s.sid == "DenyInsecureTransport"] == ["Deny"]
    error_message = "The topic refuses plain-text transport."
  }
}

run "rejects_a_bad_email_and_a_bad_group_name" {
  command = plan
  variables {
    approver_emails = ["not-an-email"]
    approver_group  = "has space"
  }
  expect_failures = [var.approver_emails, var.approver_group]
}

run "adot_reaches_both_functions_and_turns_on_machine_tracing" {
  command = apply
  variables {
    adot_layer_arn = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1"
  }
  assert {
    condition     = module.register.environment["AWS_LAMBDA_EXEC_WRAPPER"] == "/opt/otel-instrument" && module.callback.environment["AWS_LAMBDA_EXEC_WRAPPER"] == "/opt/otel-instrument" && aws_sfn_state_machine.approval.tracing_configuration[0].enabled
    error_message = "ADOT on both functions and X-Ray tracing on the machine."
  }
}

run "rejects_an_empty_audience" {
  command = plan
  variables {
    jwt_audience = []
  }
  expect_failures = [var.jwt_audience]
}

run "warns_when_the_package_was_built_for_another_architecture" {
  command = plan
  variables {
    package_dir = "../lambdas/tests/fixtures/package-x86"
  }
  expect_failures = [check.package_matches_the_build]
}
