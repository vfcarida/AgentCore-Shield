# Vended log delivery for the runtimes and, through `extra_log_sources`, the Gateways and the
# Memory. One CloudWatch Logs resource policy covers every vended log group of this stack: the
# account allows few resource policies per Region, so each delivery must not create its own
# (the Terraform side of CDK's manageDeliveryResourcePolicy: false).
#
# Log types: APPLICATION_LOGS for every source; TRACES only for Memory and Gateway sources
# (AgentCore does not offer TRACES delivery for runtimes; runtime spans come from ADOT).

locals {
  vended_prefix = "/aws/vendedlogs/bedrock-agentcore/${var.name_prefix}"

  log_sources = merge(
    { for k, r in aws_bedrockagentcore_agent_runtime.this : "runtime-${k}" => { arn = r.agent_runtime_arn, traces = false } },
    { for k, s in var.extra_log_sources : k => { arn = s.arn, traces = s.traces } },
  )
  log_source_keys = toset(concat([for k in keys(var.runtimes) : "runtime-${k}"], keys(var.extra_log_sources)))
  trace_keys      = toset([for k, s in var.extra_log_sources : k if s.traces])
}

data "aws_iam_policy_document" "delivery" {
  statement {
    sid       = "AWSLogDeliveryWrite"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:${local.partition}:logs:${local.region}:${local.account}:log-group:${local.vended_prefix}/*:log-stream:*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account}:*"]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "delivery" {
  count           = var.create_shared_delivery_policy ? 1 : 0
  policy_name     = "${var.name_prefix}-vended-log-delivery"
  policy_document = data.aws_iam_policy_document.delivery.json
}

resource "aws_cloudwatch_log_group" "vended" {
  for_each          = local.log_source_keys
  name              = "${local.vended_prefix}/${each.key}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
  tags              = var.tags
}

resource "aws_cloudwatch_log_delivery_source" "logs" {
  for_each     = local.log_source_keys
  name         = "${var.name_prefix}-${each.key}-logs"
  log_type     = "APPLICATION_LOGS"
  resource_arn = local.log_sources[each.key].arn
  tags         = var.tags
}

resource "aws_cloudwatch_log_delivery_destination" "logs" {
  for_each                  = local.log_source_keys
  name                      = "${var.name_prefix}-${each.key}-cwl"
  delivery_destination_type = "CWL"
  delivery_destination_configuration {
    destination_resource_arn = aws_cloudwatch_log_group.vended[each.key].arn
  }
  tags = var.tags
}

resource "aws_cloudwatch_log_delivery" "logs" {
  for_each                 = local.log_source_keys
  delivery_source_name     = aws_cloudwatch_log_delivery_source.logs[each.key].name
  delivery_destination_arn = aws_cloudwatch_log_delivery_destination.logs[each.key].arn
  tags                     = var.tags
  depends_on               = [aws_cloudwatch_log_resource_policy.delivery]
}

resource "aws_cloudwatch_log_delivery_destination" "xray" {
  count                     = length(local.trace_keys) > 0 ? 1 : 0
  name                      = "${var.name_prefix}-xray"
  delivery_destination_type = "XRAY"
  tags                      = var.tags
}

resource "aws_cloudwatch_log_delivery_source" "traces" {
  for_each     = local.trace_keys
  name         = "${var.name_prefix}-${each.key}-traces"
  log_type     = "TRACES"
  resource_arn = local.log_sources[each.key].arn
  tags         = var.tags
}

resource "aws_cloudwatch_log_delivery" "traces" {
  for_each                 = local.trace_keys
  delivery_source_name     = aws_cloudwatch_log_delivery_source.traces[each.key].name
  delivery_destination_arn = aws_cloudwatch_log_delivery_destination.xray[0].arn
  tags                     = var.tags
}
