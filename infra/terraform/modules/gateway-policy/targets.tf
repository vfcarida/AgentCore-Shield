# Tool schemas for the MCP Lambda targets (tools/mcp-lambdas/schemas/*.json) are served from a
# private bucket, because the inline tool schema is a nested HCL block per JSON Schema property.

resource "aws_s3_bucket" "tool_schemas" {
  bucket        = "${var.name_prefix}-tool-schemas-${local.account}-${local.region}"
  force_destroy = false
  tags          = var.tags
}

resource "aws_s3_bucket_public_access_block" "tool_schemas" {
  bucket                  = aws_s3_bucket.tool_schemas.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "tool_schemas" {
  bucket = aws_s3_bucket.tool_schemas.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "tool_schemas" {
  bucket = aws_s3_bucket.tool_schemas.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tool_schemas" {
  bucket = aws_s3_bucket.tool_schemas.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

data "aws_iam_policy_document" "tool_schemas" {
  statement {
    sid     = "DenyInsecureTransport"
    effect  = "Deny"
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.tool_schemas.arn,
      "${aws_s3_bucket.tool_schemas.arn}/*",
    ]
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

resource "aws_s3_bucket_policy" "tool_schemas" {
  bucket     = aws_s3_bucket.tool_schemas.id
  policy     = data.aws_iam_policy_document.tool_schemas.json
  depends_on = [aws_s3_bucket_public_access_block.tool_schemas]
}

resource "aws_s3_object" "tool_schema" {
  for_each     = var.mcp_lambda_targets
  bucket       = aws_s3_bucket.tool_schemas.id
  key          = "tool-schemas/${each.key}.json"
  source       = each.value.tool_schema_file
  source_hash  = filemd5(each.value.tool_schema_file)
  content_type = "application/json"
  depends_on   = [aws_s3_bucket_server_side_encryption_configuration.tool_schemas]
}

# MCP Lambda tools. Gateway tool names are <target>___<tool>, which the Cedar actions use.
resource "aws_bedrockagentcore_gateway_target" "lambda" {
  for_each           = var.mcp_lambda_targets
  name               = each.key
  description        = each.value.description
  gateway_identifier = aws_bedrockagentcore_gateway.mcp.gateway_id

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      lambda {
        lambda_arn = each.value.lambda_arn
        tool_schema {
          s3 {
            uri                     = "s3://${aws_s3_bucket.tool_schemas.id}/${aws_s3_object.tool_schema[each.key].key}"
            bucket_owner_account_id = local.account
          }
        }
      }
    }
  }
}

# HITL approval (ASI09): the Step Functions connector with the pinned state machine. Only
# StartExecution and DescribeExecution are enabled; SendTask* and GetExecutionHistory are not,
# so task tokens never reach an agent (tools/step-functions/gateway-target.hitl-approval.json).
resource "aws_bedrockagentcore_gateway_target" "hitl" {
  count              = var.hitl_state_machine_arn == null ? 0 : 1
  name               = "hitl-approval"
  description        = "Start a human approval and read its status. Task tokens are never exposed."
  gateway_identifier = aws_bedrockagentcore_gateway.mcp.gateway_id

  credential_provider_configuration {
    gateway_iam_role {}
  }

  target_configuration {
    mcp {
      connector {
        enabled = ["StartExecution", "DescribeExecution"]
        source {
          connector_id = "states"
        }
        configuration {
          name             = "StartExecution"
          parameter_values = jsonencode({ stateMachineArn = var.hitl_state_machine_arn })
        }
        configuration {
          name = "DescribeExecution"
        }
      }
    }
  }
}

# AgentCore Runtime agents behind the HTTP Gateway. Never attached to the MCP Gateway.
resource "aws_bedrockagentcore_gateway_target" "runtime" {
  for_each           = var.create_http_gateway ? var.runtime_targets : {}
  name               = each.key
  description        = each.value.description
  gateway_identifier = aws_bedrockagentcore_gateway.http[0].gateway_id

  credential_provider_configuration {
    gateway_iam_role {
      service = "bedrock-agentcore"
    }
  }

  target_configuration {
    http {
      agentcore_runtime {
        arn       = each.value.runtime_arn
        qualifier = each.value.qualifier
      }
    }
  }
}
