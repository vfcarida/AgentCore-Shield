# Human approval for payments of 250 USD or more (ASI09): the approvals table, the state machine, the Lambda that the
# state machine waits on, the API behind the approval card, and the Lambda that serves it. Code: tools/step-functions.
#
# Flow: the Gateway starts the state machine (the hitl-approval connector target) -> the register Lambda stores the Step
# Functions task token in the approvals table and notifies approvers -> an approver decides through the HTTP API (JWT) ->
# the callback Lambda finds the token by approval ID, enforces tenant and "not the requester", and calls SendTaskSuccess or
# SendTaskFailure. The task token never leaves those two Lambdas.
data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  region    = data.aws_region.current.region
  partition = data.aws_partition.current.partition
  build     = jsondecode(file("${var.package_dir}/manifest.json"))

  machine_name = "${var.name_prefix}-high-value-disbursement-hitl"

  create_topic = var.approval_topic_arn == null
  topic_arn    = local.create_topic ? aws_sns_topic.approvals[0].arn : var.approval_topic_arn
  # Cognito carries a custom scope as <resource server>/<scope>.
  api_scope = "${var.resource_server_identifier}/${var.approver_scope}"
}

check "package_matches_the_build" {
  assert {
    condition     = local.build.architecture == var.architecture
    error_message = "The packages were built for ${local.build.architecture} but architecture is ${var.architecture}. Run scripts/build_lambdas.py --arch ${var.architecture}."
  }
}

# ---- approvals table (tools/step-functions approvals_store.table_definition) ----------------
resource "aws_dynamodb_table" "approvals" {
  name         = "${var.name_prefix}-approvals"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "approvalRequestId"
  attribute {
    name = "approvalRequestId"
    type = "S"
  }
  attribute {
    name = "tenantId"
    type = "S"
  }
  attribute {
    name = "statusCreated"
    type = "S"
  }
  attribute {
    name = "approvalTokenHash"
    type = "S"
  }
  # Pending approvals of a tenant, newest first.
  global_secondary_index {
    name = "tenant-status-index"
    key_schema {
      attribute_name = "tenantId"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "statusCreated"
      key_type       = "RANGE"
    }
    projection_type    = "INCLUDE"
    non_key_attributes = ["approvalRequestId", "subjectId", "amountUsd", "reason", "status", "createdAt", "expiresAt", "requesterSub"]
  }
  # Spend an approval token: only the SHA-256 of the token is stored, never the token.
  global_secondary_index {
    name = "token-hash-index"
    key_schema {
      attribute_name = "approvalTokenHash"
      key_type       = "HASH"
    }
    projection_type    = "INCLUDE"
    non_key_attributes = ["approvalRequestId", "tenantId", "subjectId", "amountUsd", "status", "tokenExpiresAt", "consumedAt"]
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = var.kms_key_arn
  }
  point_in_time_recovery {
    enabled = true
  }
  deletion_protection_enabled = var.deletion_protection
  tags                        = var.tags
}

# ---- the topic that tells approvers about a request ---------------------------------------------------------
# Its own topic: the message carries the amount and the reason, and the operational alerts go to other people.
resource "aws_sns_topic" "approvals" {
  count             = local.create_topic ? 1 : 0
  name              = "${var.name_prefix}-approvals"
  kms_master_key_id = var.kms_key_arn
  tags              = var.tags
}

data "aws_iam_policy_document" "approvals_topic" {
  count = local.create_topic ? 1 : 0
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sns:Publish", "sns:Subscribe"]
    resources = [aws_sns_topic.approvals[0].arn]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sns_topic_policy" "approvals" {
  count  = local.create_topic ? 1 : 0
  arn    = aws_sns_topic.approvals[0].arn
  policy = data.aws_iam_policy_document.approvals_topic[0].json
}

# Each address has to confirm the first message.
resource "aws_sns_topic_subscription" "approvers" {
  for_each  = local.create_topic ? toset(var.approver_emails) : toset([])
  topic_arn = aws_sns_topic.approvals[0].arn
  protocol  = "email"
  endpoint  = each.value
}

# ---- the register Lambda: the task the state machine waits on --------------------------------
data "aws_iam_policy_document" "register" {
  statement {
    sid       = "StoreApproval"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.approvals.arn]
  }
  statement {
    sid       = "NotifyApprovers"
    actions   = ["sns:Publish"]
    resources = [local.topic_arn]
  }
  statement {
    sid       = "UseDataKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = distinct([var.kms_key_arn, coalesce(var.approval_topic_kms_key_arn, var.kms_key_arn)])
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["dynamodb.${local.region}.amazonaws.com", "sns.${local.region}.amazonaws.com"]
    }
  }
}

module "register" {
  source = "../lambda-function"

  name                = "${var.name_prefix}-hitl-register"
  description         = "Stores the Step Functions task token of an approval and notifies approvers. The token is never returned or logged."
  tags                = var.tags
  package_file        = "${var.package_dir}/${local.build.functions["hitl-register"].file}"
  handler             = local.build.functions["hitl-register"].handler
  kms_key_arn         = var.kms_key_arn
  architecture        = var.architecture
  timeout_seconds     = 10
  memory_size_mb      = var.memory_size_mb
  log_retention_days  = var.log_retention_days
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  environment = {
    APPROVALS_TABLE    = aws_dynamodb_table.approvals.name
    APPROVAL_TOPIC_ARN = local.topic_arn
  }
  role_policies = { register = data.aws_iam_policy_document.register.json }
}

# ---- the state machine, rendered from the control library -------------------------------------
module "workflow" {
  source              = "../control-renderer"
  control_library_dir = var.control_library_dir
  artifact_ids        = ["hitl-approval-workflow"]
  params = {
    hitl_register_function_arn = module.register.arn
    approvals_table_name       = aws_dynamodb_table.approvals.name
  }
}

resource "aws_cloudwatch_log_group" "machine" {
  # Vended logs of the state machine. Execution data is not logged (level ERROR, no execution data).
  name              = "/aws/vendedlogs/states/${local.machine_name}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

data "aws_iam_policy_document" "machine_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:states:${local.region}:${local.account}:stateMachine:${local.machine_name}"]
    }
  }
}

data "aws_iam_policy_document" "machine" {
  statement {
    sid       = "InvokeRegister"
    actions   = ["lambda:InvokeFunction"]
    resources = [module.register.arn]
  }
  # MarkExpired: a heartbeat or total timeout marks the approval EXPIRED.
  statement {
    sid       = "MarkExpired"
    actions   = ["dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.approvals.arn]
  }
  statement {
    sid       = "UseDataKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["dynamodb.${local.region}.amazonaws.com"]
    }
  }
  # Log delivery actions have no resource-level permissions (docs/adr/0001-wildcard-resources.md).
  statement {
    sid = "DeliverLogs"
    actions = [
      "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery",
      "logs:ListLogDeliveries", "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
    ]
    resources = ["*"]
  }
}

resource "aws_iam_role" "machine" {
  name               = local.machine_name
  assume_role_policy = data.aws_iam_policy_document.machine_trust.json
  tags               = var.tags
}

resource "aws_iam_role_policy" "machine" {
  name   = "approval-workflow"
  role   = aws_iam_role.machine.id
  policy = data.aws_iam_policy_document.machine.json
}

resource "aws_sfn_state_machine" "approval" {
  name       = local.machine_name
  role_arn   = aws_iam_role.machine.arn
  type       = "STANDARD"
  definition = module.workflow.files["hitl-approval-workflow"]
  logging_configuration {
    level                  = "ERROR"
    include_execution_data = false
    log_destination        = "${aws_cloudwatch_log_group.machine.arn}:*"
  }
  tracing_configuration {
    enabled = var.adot_layer_arn != null
  }
  tags       = var.tags
  depends_on = [aws_iam_role_policy.machine]
}

# ---- the callback Lambda and the API behind the approval card ---------------------------------
data "aws_iam_policy_document" "callback" {
  statement {
    sid       = "ReadAndDecideApprovals"
    actions   = ["dynamodb:GetItem", "dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.approvals.arn]
  }
  statement {
    sid       = "ListPendingApprovals"
    actions   = ["dynamodb:Query"]
    resources = ["${aws_dynamodb_table.approvals.arn}/index/tenant-status-index"]
  }
  # SendTask* take a task token, not a resource, so there is nothing narrower to name.
  statement {
    sid       = "AnswerTheWaitingTask"
    actions   = ["states:SendTaskSuccess", "states:SendTaskFailure", "states:SendTaskHeartbeat"]
    resources = ["*"]
  }
  statement {
    sid       = "UseDataKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["dynamodb.${local.region}.amazonaws.com"]
    }
  }
}

module "callback" {
  source = "../lambda-function"

  name                = "${var.name_prefix}-hitl-callback"
  description         = "API of the approval card: lists pending approvals and records a decision. Enforces tenant, scope, approver group and not-the-requester."
  tags                = var.tags
  package_file        = "${var.package_dir}/${local.build.functions["hitl-callback"].file}"
  handler             = local.build.functions["hitl-callback"].handler
  kms_key_arn         = var.kms_key_arn
  architecture        = var.architecture
  timeout_seconds     = 10
  memory_size_mb      = var.memory_size_mb
  log_retention_days  = var.log_retention_days
  adot_layer_arn      = var.adot_layer_arn
  adot_sampling_ratio = var.adot_sampling_ratio
  environment = {
    APPROVALS_TABLE = aws_dynamodb_table.approvals.name
    TENANT_CLAIM    = var.tenant_claim
    APPROVER_GROUP  = var.approver_group
  }
  role_policies = { callback = data.aws_iam_policy_document.callback.json }
}

resource "aws_apigatewayv2_api" "approvals" {
  name          = "${var.name_prefix}-approvals"
  description   = "Approval card API (tools/step-functions hitl_callback). JWT only."
  protocol_type = "HTTP"
  tags          = var.tags
}

resource "aws_apigatewayv2_authorizer" "jwt" {
  api_id           = aws_apigatewayv2_api.approvals.id
  name             = "cognito"
  authorizer_type  = "JWT"
  identity_sources = ["$request.header.Authorization"]
  jwt_configuration {
    issuer   = var.jwt_issuer
    audience = var.jwt_audience
  }
}

resource "aws_apigatewayv2_integration" "callback" {
  api_id                 = aws_apigatewayv2_api.approvals.id
  integration_type       = "AWS_PROXY"
  integration_uri        = module.callback.arn
  payload_format_version = "2.0"
}

# Every route needs the JWT and the approver scope. The Lambda checks the scope again (fail closed).
resource "aws_apigatewayv2_route" "approvals" {
  for_each = toset([
    "GET /approvals/pending",
    "POST /approvals/{approvalRequestId}/heartbeat",
    "POST /approvals/{approvalRequestId}/decision",
  ])
  api_id               = aws_apigatewayv2_api.approvals.id
  route_key            = each.value
  target               = "integrations/${aws_apigatewayv2_integration.callback.id}"
  authorization_type   = "JWT"
  authorizer_id        = aws_apigatewayv2_authorizer.jwt.id
  authorization_scopes = [local.api_scope]
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.approvals.id
  name        = "$default"
  auto_deploy = true
  default_route_settings {
    throttling_burst_limit = var.api_burst_limit
    throttling_rate_limit  = var.api_rate_limit
  }
  tags = var.tags
}

resource "aws_lambda_permission" "api" {
  statement_id  = "AllowApprovalApi"
  action        = "lambda:InvokeFunction"
  function_name = module.callback.name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.approvals.execution_arn}/*/*"
}
