# One execution role per runtime, following the AgentCore Runtime execution role reference,
# narrowed: GetWorkloadAccessTokenForUserId is denied (AWS recommends this when JWTs are
# available), model access is limited to the listed model ARNs, and no Memory data-plane
# action is granted (agents reach Memory only through the Gateway).

data "aws_iam_policy_document" "runtime_trust" {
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
      values   = ["arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:*"]
    }
  }
}

resource "aws_iam_role" "runtime" {
  for_each           = var.runtimes
  name               = "${var.name_prefix}-rt-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.runtime_trust.json
  tags               = var.tags
}

data "aws_iam_policy_document" "runtime_base" {
  for_each = var.runtimes

  statement {
    sid       = "PullImage"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
    resources = [local.ecr_repo_arns[each.key]]
  }

  # ECR, X-Ray, and CloudWatch metrics do not support resource-level permissions for these
  # actions. See docs/adr/0001-wildcard-resources.md.
  statement {
    sid       = "EcrAuthorization"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid       = "XRay"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets"]
    resources = ["*"]
  }
  statement {
    sid       = "Metrics"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["bedrock-agentcore"]
    }
  }

  statement {
    sid       = "RuntimeLogGroups"
    actions   = ["logs:CreateLogGroup", "logs:DescribeLogStreams"]
    resources = ["arn:${local.partition}:logs:${local.region}:${local.account}:log-group:/aws/bedrock-agentcore/runtimes/*"]
  }
  statement {
    sid       = "RuntimeLogStreams"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:${local.partition}:logs:${local.region}:${local.account}:log-group:/aws/bedrock-agentcore/runtimes/*:log-stream:*"]
  }
  statement {
    sid       = "DescribeLogGroups"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["arn:${local.partition}:logs:${local.region}:${local.account}:log-group:*"]
  }

  statement {
    sid     = "WorkloadAccessToken"
    actions = ["bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetWorkloadAccessTokenForJWT"]
    resources = [
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default",
      "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default/workload-identity/${local.runtime_names[each.key]}-*",
    ]
  }
  statement {
    sid       = "NoUserIdTokens"
    effect    = "Deny"
    actions   = ["bedrock-agentcore:GetWorkloadAccessTokenForUserId"]
    resources = ["*"]
  }

  # SSM warm-up: large configuration lives in SSM because of the V2 environment size limit.
  statement {
    sid     = "ReadConfig"
    actions = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"]
    # GetParametersByPath is authorized on the path itself, not on parameter/<path>/* (first live apply).
    resources = [
      "arn:${local.partition}:ssm:${local.region}:${local.account}:parameter${var.ssm_parameter_prefix}/${each.key}",
      "arn:${local.partition}:ssm:${local.region}:${local.account}:parameter${var.ssm_parameter_prefix}/${each.key}/*",
    ]
  }
  statement {
    sid       = "DecryptConfigAndData"
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${local.region}.amazonaws.com", "s3vectors.${local.region}.amazonaws.com"]
    }
  }

  dynamic "statement" {
    for_each = length(each.value.bedrock_model_arns) > 0 ? [1] : []
    content {
      sid       = "InvokeModels"
      actions   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
      resources = each.value.bedrock_model_arns
    }
  }

  dynamic "statement" {
    for_each = var.guardrail_arn == null ? [] : [1]
    content {
      sid       = "ApplyGuardrail"
      actions   = ["bedrock:ApplyGuardrail"]
      resources = [var.guardrail_arn]
    }
  }

  dynamic "statement" {
    for_each = each.value.query_vectors && var.vector_index_arn != null ? [1] : []
    content {
      sid       = "QueryVectors"
      actions   = ["s3vectors:QueryVectors", "s3vectors:GetVectors"]
      resources = [var.vector_index_arn]
    }
  }

  # OBO token exchange (spec 01): the token vault and the credential providers this agent uses.
  dynamic "statement" {
    for_each = length(each.value.oauth2_credential_provider_arns) > 0 ? [1] : []
    content {
      sid     = "OboTokenExchange"
      actions = ["bedrock-agentcore:GetResourceOauth2Token"]
      resources = concat(
        ["arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:token-vault/default"],
        each.value.oauth2_credential_provider_arns,
        [
          "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default",
          "arn:${local.partition}:bedrock-agentcore:${local.region}:${local.account}:workload-identity-directory/default/workload-identity/${local.runtime_names[each.key]}-*",
        ],
      )
    }
  }
  dynamic "statement" {
    for_each = length(each.value.oauth2_secret_arns) > 0 ? [1] : []
    content {
      sid       = "OboProviderSecret"
      actions   = ["secretsmanager:GetSecretValue"]
      resources = each.value.oauth2_secret_arns
    }
  }

  dynamic "statement" {
    for_each = length(each.value.kms_sign_key_arns) > 0 ? [1] : []
    content {
      sid       = "SignAgentCards"
      actions   = ["kms:Sign", "kms:GetPublicKey"]
      resources = each.value.kms_sign_key_arns
    }
  }
}

resource "aws_iam_role_policy" "runtime_base" {
  for_each = var.runtimes
  name     = "runtime-base"
  role     = aws_iam_role.runtime[each.key].id
  policy   = data.aws_iam_policy_document.runtime_base[each.key].json
}

# A2A calls between runtimes (Supervisor -> specialists, SigV4). Attached after the targets
# exist; a runtime may only call the runtimes it names in `invokes`.
data "aws_iam_policy_document" "runtime_peers" {
  for_each = { for k, r in var.runtimes : k => r if length(r.invokes) > 0 }

  statement {
    sid     = "InvokePeers"
    actions = ["bedrock-agentcore:InvokeAgentRuntime"]
    resources = flatten([
      for peer in each.value.invokes : [
        aws_bedrockagentcore_agent_runtime.this[peer].agent_runtime_arn,
        "${aws_bedrockagentcore_agent_runtime.this[peer].agent_runtime_arn}/runtime-endpoint/*",
      ]
    ])
  }
}

resource "aws_iam_role_policy" "runtime_peers" {
  for_each = data.aws_iam_policy_document.runtime_peers
  name     = "runtime-peers"
  role     = aws_iam_role.runtime[each.key].id
  policy   = each.value.json
}
