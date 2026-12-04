# Gateways are segregated by protocol type:
#
# - MCP Gateway (protocol_type = "MCP"): MCP Lambda tools and the Step Functions connector.
# - HTTP Gateway (no protocol_type): AgentCore Runtime targets and, once a provider supports
#   target_configuration.http.connector, the agentcore-memory connector.
#
# The service also refuses HTTP targets on an MCP Gateway; keeping them in separate resources and
# variables makes the split visible in review and fails the plan before the API call.
#
# Both Gateways use the same Cedar policy engine in ENFORCE mode. A Gateway that the policies do
# not name is denied by default (fail closed).

resource "aws_bedrockagentcore_policy_engine" "this" {
  name               = replace("${var.name_prefix}_policies", "-", "_")
  description        = "AgentCore Shield control-library policies"
  encryption_key_arn = var.kms_key_arn
  tags               = var.tags
}

resource "aws_bedrockagentcore_gateway" "mcp" {
  name            = "${var.name_prefix}-mcp"
  description     = "AgentCore Shield MCP tools"
  role_arn        = aws_iam_role.mcp_gateway.arn
  kms_key_arn     = var.kms_key_arn
  protocol_type   = "MCP"
  authorizer_type = "CUSTOM_JWT"

  authorizer_configuration {
    custom_jwt_authorizer {
      discovery_url   = var.jwt_discovery_url
      allowed_clients = var.jwt_allowed_clients
    }
  }

  protocol_configuration {
    mcp {
      supported_versions = var.mcp_supported_versions
      # Matches the Runtime max_lifetime and the 8h Dogwood window.
      session_configuration {
        session_timeout_in_seconds = var.session_timeout_seconds
      }
    }
  }

  # At most one REQUEST and one RESPONSE interceptor (spec 04), hence request-pipeline.
  interceptor_configuration {
    interception_points = ["REQUEST"]
    interceptor {
      lambda {
        arn = var.request_interceptor_lambda_arn
      }
    }
    input_configuration {
      pass_request_headers = true
    }
  }

  interceptor_configuration {
    interception_points = ["RESPONSE"]
    interceptor {
      lambda {
        arn = var.response_interceptor_lambda_arn
      }
    }
    input_configuration {
      pass_request_headers = false
    }
  }

  policy_engine_configuration {
    arn  = aws_bedrockagentcore_policy_engine.this.policy_engine_arn
    mode = "ENFORCE"
  }

  tags       = var.tags
  depends_on = [aws_iam_role_policy.mcp_gateway]
}

resource "aws_bedrockagentcore_gateway" "http" {
  count           = var.create_http_gateway ? 1 : 0
  name            = "${var.name_prefix}-http"
  description     = "AgentCore Shield HTTP targets (Runtime agents, Memory connector)"
  role_arn        = aws_iam_role.http_gateway[0].arn
  kms_key_arn     = var.kms_key_arn
  authorizer_type = "CUSTOM_JWT"

  authorizer_configuration {
    custom_jwt_authorizer {
      discovery_url   = var.jwt_discovery_url
      allowed_clients = var.jwt_allowed_clients
    }
  }

  interceptor_configuration {
    interception_points = ["REQUEST"]
    interceptor {
      lambda {
        arn = var.request_interceptor_lambda_arn
      }
    }
    input_configuration {
      pass_request_headers = true
    }
  }

  interceptor_configuration {
    interception_points = ["RESPONSE"]
    interceptor {
      lambda {
        arn = var.response_interceptor_lambda_arn
      }
    }
    input_configuration {
      pass_request_headers = false
    }
  }

  policy_engine_configuration {
    arn  = aws_bedrockagentcore_policy_engine.this.policy_engine_arn
    mode = "ENFORCE"
  }

  tags       = var.tags
  depends_on = [aws_iam_role_policy.http_gateway]
}
