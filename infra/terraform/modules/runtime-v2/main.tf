# AgentCore Runtime v2 agents: the Supervisor (AG-UI, JWT inbound) and the A2A specialists
# (A2A, SigV4 inbound). Every runtime pins platform_version = "V2" and max_lifetime = 28800:
# both are optional+computed in the provider, so leaving them out lets the service pick values
# that then show up as drift after apply.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition
  region    = data.aws_region.current.region

  runtime_names = { for k, r in var.runtimes : k => replace("${var.name_prefix}_${k}", "-", "_") }

  # <account>.dkr.ecr.<region>.amazonaws.com/<repository>@sha256:<digest> or :<tag>
  ecr_repo_arns = {
    for k, r in var.runtimes : k => format(
      "arn:%s:ecr:%s:%s:repository/%s",
      local.partition,
      regex("^[0-9]{12}\\.dkr\\.ecr\\.([a-z0-9-]+)\\.amazonaws\\.com/", r.container_uri)[0],
      regex("^([0-9]{12})\\.dkr\\.ecr\\.", r.container_uri)[0],
      regex("^[^/]+/([^@:]+)", r.container_uri)[0],
    )
  }
}

resource "aws_bedrockagentcore_agent_runtime" "this" {
  for_each           = var.runtimes
  agent_runtime_name = local.runtime_names[each.key]
  description        = each.value.description
  role_arn           = aws_iam_role.runtime[each.key].arn

  platform_version = "V2"

  lifecycle_configuration = [{
    idle_runtime_session_timeout = each.value.idle_session_timeout_seconds
    max_lifetime                 = var.max_lifetime_seconds
  }]

  agent_runtime_artifact {
    container_configuration {
      container_uri = each.value.container_uri
    }
  }

  network_configuration {
    network_mode = var.private_vpc == null ? "PUBLIC" : "VPC"

    dynamic "network_mode_config" {
      for_each = var.private_vpc == null ? [] : [var.private_vpc]
      content {
        subnets         = network_mode_config.value.subnet_ids
        security_groups = network_mode_config.value.security_group_ids
      }
    }
  }

  protocol_configuration {
    server_protocol = each.value.server_protocol
  }

  # JWT inbound for user-facing runtimes; no authorizer means SigV4 (IAM) inbound, used by the
  # A2A specialists that only the Supervisor calls.
  dynamic "authorizer_configuration" {
    for_each = each.value.inbound_auth == "jwt" ? [1] : []
    content {
      custom_jwt_authorizer {
        discovery_url   = var.jwt_discovery_url
        allowed_clients = var.jwt_allowed_clients
      }
    }
  }

  request_header_configuration {
    # The service accepts Authorization in the allowlist only for a runtime with a JWT authorizer (first live apply).
    request_header_allowlist = each.value.inbound_auth == "jwt" ? each.value.request_header_allowlist : [for h in each.value.request_header_allowlist : h if lower(h) != "authorization"]
  }

  # SHIELD_SSM_PREFIX is the bootstrap variable the agents read (runtime_support.BOOTSTRAP_ENV_VARS);
  # it is set here so it always matches the ReadConfig scope of the execution role.
  environment_variables = merge(each.value.environment_variables, {
    SHIELD_SSM_PREFIX = "${var.ssm_parameter_prefix}/${each.key}"
  })

  tags       = var.tags
  depends_on = [aws_iam_role_policy.runtime_base]
}

check "runtime_invariants" {
  assert {
    condition     = alltrue([for r in aws_bedrockagentcore_agent_runtime.this : r.platform_version == "V2"])
    error_message = "Every AgentCore Runtime must use platform_version V2."
  }
}
