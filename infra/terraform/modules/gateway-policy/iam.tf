data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  region    = data.aws_region.current.region

  # Whether the state machine target exists must be known at plan time, even when the ARN is created in the same apply.
  hitl_enabled       = var.enable_hitl_target == null ? var.hitl_state_machine_arn != null : var.enable_hitl_target
  state_machine_name = try(element(split(":", var.hitl_state_machine_arn), 6), null)
  lambda_arns = distinct(concat(
    [var.request_interceptor_lambda_arn, var.response_interceptor_lambda_arn],
    [for t in values(var.mcp_lambda_targets) : t.lambda_arn],
  ))
}

data "aws_iam_policy_document" "gateway_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["bedrock-agentcore.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:gateway/*"]
    }
  }
}

# MCP Gateway role: interceptors, MCP Lambda targets, the HITL state machine, tool schemas.
resource "aws_iam_role" "mcp_gateway" {
  name               = "${var.name_prefix}-mcp-gateway"
  assume_role_policy = data.aws_iam_policy_document.gateway_trust.json
  tags               = var.tags
}

data "aws_iam_policy_document" "mcp_gateway" {
  # The Gateway reads its policy engine and asks it for every decision. Without GetPolicyEngine, CreateGateway fails
  # ("Access denied while calling GetPolicyEngine", first live apply, 2026-12).
  statement {
    sid     = "UsePolicyEngine"
    actions = ["bedrock-agentcore:GetPolicyEngine", "bedrock-agentcore:AuthorizeAction", "bedrock-agentcore:PartiallyAuthorizeActions"]
    resources = [
      aws_bedrockagentcore_policy_engine.this.policy_engine_arn,
      "${aws_bedrockagentcore_policy_engine.this.policy_engine_arn}/*",
      # AuthorizeAction is evaluated on the Gateway (first live apply). Its ARN ends in a service-chosen suffix, so the
      # role is scoped to the name of its own Gateway and not to the other one.
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:gateway/${var.name_prefix}-mcp-*",
    ]
  }

  statement {
    sid       = "InvokeInterceptorsAndTools"
    actions   = ["lambda:InvokeFunction"]
    resources = local.lambda_arns
  }

  # The engine holds temporal (Dogwood) policies, so the Gateway mints a workload access token for the caller's
  # policy session on every call. Without it every tool call failed with "Failed to get workload identity token"
  # (first live run). The Gateway's workload identity is named after its ID, <prefix>-mcp-<suffix>.
  statement {
    sid     = "PolicySessionWorkloadIdentity"
    actions = ["bedrock-agentcore:GetWorkloadAccessToken"]
    resources = [
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default",
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default/workload-identity/${var.name_prefix}-mcp-*",
    ]
  }

  # The guardrail forbid (control-library/guardrails/) asks Bedrock Guardrails for a score during policy evaluation.
  # Without it the engine answered "Insufficient Permissions for Policy Evaluation" (first live run). The action has
  # no resource-level permission (docs/adr/0001-wildcard-resources.md).
  statement {
    sid       = "EvaluatePolicyGuardrails"
    actions   = ["bedrock:InvokeGuardrailChecks"]
    resources = ["*"]
  }

  # Only StartExecution and DescribeExecution are exposed (spec 04): task tokens never reach an agent.
  dynamic "statement" {
    for_each = local.hitl_enabled ? [1] : []
    content {
      sid       = "StartHitlApproval"
      actions   = ["states:StartExecution"]
      resources = [var.hitl_state_machine_arn]
    }
  }
  dynamic "statement" {
    for_each = local.hitl_enabled ? [1] : []
    content {
      sid       = "DescribeHitlApproval"
      actions   = ["states:DescribeExecution"]
      resources = ["arn:${local.partition}:states:${local.region}:${local.account}:execution:${local.state_machine_name}:*"]
    }
  }

  statement {
    sid       = "ReadToolSchemas"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.tool_schemas.arn}/*"]
  }

  statement {
    sid       = "UseDataKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [var.kms_key_arn]
    # No kms:ViaService condition: the Gateway encrypts its targets with the role's own credentials, not through
    # another service, and the condition denied CreateGateway (first live apply, 2026-12). The key is still the only resource.
  }
}

resource "aws_iam_role_policy" "mcp_gateway" {
  name   = "mcp-gateway"
  role   = aws_iam_role.mcp_gateway.id
  policy = data.aws_iam_policy_document.mcp_gateway.json
}

# HTTP Gateway role: AgentCore Runtime targets and the Memory connector data plane.
resource "aws_iam_role" "http_gateway" {
  count              = var.create_http_gateway ? 1 : 0
  name               = "${var.name_prefix}-http-gateway"
  assume_role_policy = data.aws_iam_policy_document.gateway_trust.json
  tags               = var.tags
}

data "aws_iam_policy_document" "http_gateway" {
  count = var.create_http_gateway ? 1 : 0

  # The Gateway reads its policy engine and asks it for every decision. Without GetPolicyEngine, CreateGateway fails
  # ("Access denied while calling GetPolicyEngine", first live apply, 2026-12).
  statement {
    sid     = "UsePolicyEngine"
    actions = ["bedrock-agentcore:GetPolicyEngine", "bedrock-agentcore:AuthorizeAction", "bedrock-agentcore:PartiallyAuthorizeActions"]
    resources = [
      aws_bedrockagentcore_policy_engine.this.policy_engine_arn,
      "${aws_bedrockagentcore_policy_engine.this.policy_engine_arn}/*",
      # AuthorizeAction is evaluated on the Gateway (first live apply). Its ARN ends in a service-chosen suffix, so the
      # role is scoped to the name of its own Gateway and not to the other one.
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:gateway/${var.name_prefix}-http-*",
    ]
  }

  statement {
    sid       = "InvokeInterceptors"
    actions   = ["lambda:InvokeFunction"]
    resources = [var.request_interceptor_lambda_arn, var.response_interceptor_lambda_arn]
  }

  # The same policy engine holds temporal policies: the Gateway mints a workload access token for the policy session.
  statement {
    sid     = "PolicySessionWorkloadIdentity"
    actions = ["bedrock-agentcore:GetWorkloadAccessToken"]
    resources = [
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default",
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default/workload-identity/${var.name_prefix}-http-*",
    ]
  }

  dynamic "statement" {
    for_each = length(var.runtime_targets) > 0 ? [1] : []
    content {
      sid       = "InvokeRuntimeTargets"
      actions   = ["bedrock-agentcore:InvokeAgentRuntime"]
      resources = flatten([for t in values(var.runtime_targets) : [t.runtime_arn, "${t.runtime_arn}/runtime-endpoint/*"]])
    }
  }

  dynamic "statement" {
    for_each = var.memory_arn == null ? [] : [1]
    content {
      sid = "MemoryConnectorDataPlane"
      actions = [
        "bedrock-agentcore:CreateEvent",
        "bedrock-agentcore:ListEvents",
        "bedrock-agentcore:GetEvent",
        "bedrock-agentcore:RetrieveMemoryRecords",
        "bedrock-agentcore:ListMemoryRecords",
      ]
      resources = [var.memory_arn]
    }
  }

  statement {
    sid       = "UseDataKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [var.kms_key_arn]
    # No kms:ViaService condition: the Gateway encrypts its targets with the role's own credentials, not through
    # another service, and the condition denied CreateGateway (first live apply, 2026-12). The key is still the only resource.
  }
}

resource "aws_iam_role_policy" "http_gateway" {
  count  = var.create_http_gateway ? 1 : 0
  name   = "http-gateway"
  role   = aws_iam_role.http_gateway[0].id
  policy = data.aws_iam_policy_document.http_gateway[0].json
}
