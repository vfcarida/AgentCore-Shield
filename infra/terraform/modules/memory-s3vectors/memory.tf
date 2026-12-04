data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account     = data.aws_caller_identity.current.account_id
  partition   = data.aws_partition.current.partition
  region      = data.aws_region.current.region
  memory_name = replace("${var.name_prefix}_memory", "-", "_")

  # aws_bedrockagentcore_memory (aws 6.75) cannot declare namespace keys, and the episodic
  # templates use the custom {tenantid} key. With keys the Memory is created through awscc;
  # without keys, through aws. Strategies are always aws_bedrockagentcore_memory_strategy.
  use_awscc_memory = length(var.namespace_keys) > 0

  memory_id  = local.use_awscc_memory ? awscc_bedrockagentcore_memory.this[0].memory_id : aws_bedrockagentcore_memory.this[0].id
  memory_arn = local.use_awscc_memory ? awscc_bedrockagentcore_memory.this[0].memory_arn : aws_bedrockagentcore_memory.this[0].arn

  # Strategies in a fixed order; each one waits for the previous one plus a delay, because the
  # service rejects a strategy change while the Memory is still updating from the last one.
  strategy_list = [for k in sort(keys(var.strategies)) : merge(var.strategies[k], { key = k })]
}

resource "awscc_bedrockagentcore_memory" "this" {
  count                     = local.use_awscc_memory ? 1 : 0
  name                      = local.memory_name
  description               = var.memory_description
  event_expiry_duration     = var.event_expiry_days
  encryption_key_arn        = var.kms_key_arn
  memory_execution_role_arn = var.memory_execution_role_arn

  namespace_keys = [
    for k in var.namespace_keys : {
      key        = k.key
      validation = { regex_pattern = k.regex_pattern }
    }
  ]

  tags = var.tags

  # Strategies are managed by aws_bedrockagentcore_memory_strategy below, not inline.
  lifecycle {
    ignore_changes = [memory_strategies]
  }
}

resource "aws_bedrockagentcore_memory" "this" {
  count                     = local.use_awscc_memory ? 0 : 1
  name                      = local.memory_name
  description               = var.memory_description
  event_expiry_duration     = var.event_expiry_days
  encryption_key_arn        = var.kms_key_arn
  memory_execution_role_arn = var.memory_execution_role_arn
  tags                      = var.tags
}

module "strategy_0" {
  source       = "./strategy-slot"
  strategy     = try(local.strategy_list[0], null)
  memory_id    = local.memory_id
  after        = local.memory_id
  create_delay = "0s"
  name_prefix  = local.memory_name
}

module "strategy_1" {
  source       = "./strategy-slot"
  strategy     = try(local.strategy_list[1], null)
  memory_id    = local.memory_id
  after        = module.strategy_0.done
  create_delay = var.strategy_creation_delay
  name_prefix  = local.memory_name
}

module "strategy_2" {
  source       = "./strategy-slot"
  strategy     = try(local.strategy_list[2], null)
  memory_id    = local.memory_id
  after        = module.strategy_1.done
  create_delay = var.strategy_creation_delay
  name_prefix  = local.memory_name
}

module "strategy_3" {
  source       = "./strategy-slot"
  strategy     = try(local.strategy_list[3], null)
  memory_id    = local.memory_id
  after        = module.strategy_2.done
  create_delay = var.strategy_creation_delay
  name_prefix  = local.memory_name
}

module "strategy_4" {
  source       = "./strategy-slot"
  strategy     = try(local.strategy_list[4], null)
  memory_id    = local.memory_id
  after        = module.strategy_3.done
  create_delay = var.strategy_creation_delay
  name_prefix  = local.memory_name
}

module "strategy_5" {
  source       = "./strategy-slot"
  strategy     = try(local.strategy_list[5], null)
  memory_id    = local.memory_id
  after        = module.strategy_4.done
  create_delay = var.strategy_creation_delay
  name_prefix  = local.memory_name
}

# Gateway-only access (catalog artifact memory-gateway-only-resource-policy). The memory_arn
# token is this Memory; the gateway tokens are the Gateway that hosts the Memory connector.
module "memory_policy" {
  count               = var.attach_gateway_only_policy ? 1 : 0
  source              = "../control-renderer"
  control_library_dir = var.control_library_dir
  artifact_ids        = ["memory-gateway-only-resource-policy"]
  params = {
    gateway_arn                = var.memory_gateway_arn
    gateway_execution_role_arn = var.memory_gateway_role_arn
    memory_arn                 = local.memory_arn
  }
}

resource "aws_bedrockagentcore_resource_policy" "memory" {
  count        = var.attach_gateway_only_policy ? 1 : 0
  resource_arn = local.memory_arn
  policy       = jsonencode(jsondecode(module.memory_policy[0].files["memory-gateway-only-resource-policy"]))

  lifecycle {
    precondition {
      condition     = var.memory_gateway_arn != null && var.memory_gateway_role_arn != null
      error_message = "memory_gateway_arn and memory_gateway_role_arn are required when attach_gateway_only_policy is true."
    }
  }
}
