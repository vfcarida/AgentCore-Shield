# AWS Agent Registry with manual approval, the four IAM personas of spec 05, and the EventBridge
# schedule that runs the registry publisher (tools/registry-publisher).
#
# The persona policies come from personas.json, a copy of scripts/registry_governance.py
# (_ACTIONS and _DENIED); verify_parity.py fails if the two differ.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  region    = data.aws_region.current.region
  personas  = jsondecode(file("${path.module}/personas.json")).personas

  registry_arn = awscc_agentregistry_registry.this.registry_arn
}

resource "awscc_agentregistry_registry" "this" {
  name        = "${var.name_prefix}-registry"
  description = "AgentCore Shield MCP servers, A2A agents, and skills. Records need a Curator approval."

  authorizer_type = "AWS_IAM"

  # Empty rules: every submitted record waits for a Curator.
  approval_configuration = {
    auto_approval_rules = []
  }

  encryption_configuration = {
    kms_key_arn = var.kms_key_arn
  }

  tags = [for k, v in var.tags : { key = k, value = v }]
}

data "aws_iam_policy_document" "persona_trust" {
  for_each = var.persona_principals

  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = each.value
    }
  }
}

resource "aws_iam_role" "persona" {
  for_each           = var.persona_principals
  name               = "${var.name_prefix}-registry-${lower(each.key)}"
  assume_role_policy = data.aws_iam_policy_document.persona_trust[each.key].json
  tags               = var.tags
}

data "aws_iam_policy_document" "persona" {
  for_each = var.persona_principals

  statement {
    sid     = "${each.key}Allow"
    actions = local.personas[each.key].allow
    # Same scope as registry_governance.persona_policy: this registry and its records; Admin also
    # needs the account scope because CreateRegistry has no registry ARN yet.
    resources = concat(
      [local.registry_arn, "${local.registry_arn}/record/*"],
      each.key == "Admin" ? ["arn:${local.partition}:agent-registry:${local.region}:${local.account}:*"] : [],
    )
  }

  statement {
    sid       = "${each.key}DenyOtherDuties"
    effect    = "Deny"
    actions   = local.personas[each.key].deny
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "persona" {
  for_each = var.persona_principals
  name     = "registry-${lower(each.key)}"
  role     = aws_iam_role.persona[each.key].id
  policy   = data.aws_iam_policy_document.persona[each.key].json
}

# Registry publisher: rebuilds and signs the manifest on a schedule. The Lambda comes from modules/registry-publisher
# (create_registry_publisher) or from one you deployed yourself; this module wires the trigger.
locals {
  # Must be known at plan time, even when the Lambda is created in the same apply.
  publisher_enabled = var.enable_publisher == null ? var.publisher_lambda_arn != null : var.enable_publisher
}

resource "aws_cloudwatch_event_rule" "publisher" {
  count               = local.publisher_enabled ? 1 : 0
  name                = "${var.name_prefix}-registry-publisher"
  description         = "Run the AgentCore Shield registry publisher."
  schedule_expression = var.publisher_schedule
  state               = "ENABLED"
  tags                = var.tags
}

resource "aws_cloudwatch_event_target" "publisher" {
  count     = local.publisher_enabled ? 1 : 0
  rule      = aws_cloudwatch_event_rule.publisher[0].name
  target_id = "registry-publisher"
  arn       = var.publisher_lambda_arn

  retry_policy {
    maximum_retry_attempts       = 2
    maximum_event_age_in_seconds = 3600
  }
}

resource "aws_lambda_permission" "publisher" {
  count         = local.publisher_enabled ? 1 : 0
  statement_id  = "AllowEventBridgeSchedule"
  action        = "lambda:InvokeFunction"
  function_name = var.publisher_lambda_arn
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.publisher[0].arn
}
