# One link of the strategy chain: wait for the previous strategy (`after`) plus `create_delay`,
# then create this strategy. A slot with `strategy = null` creates nothing and passes `after` on.

terraform {
  required_version = ">= 1.11.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.68.0"
    }
    time = {
      source  = "hashicorp/time"
      version = ">= 0.13.0"
    }
  }
}

variable "strategy" {
  description = "Strategy settings, or null for an empty slot."
  type = object({
    key                            = string
    type                           = string
    description                    = optional(string)
    namespace_templates            = list(string)
    reflection_namespace_templates = optional(list(string), [])
  })
  default = null
}

variable "memory_id" {
  type = string
}

variable "after" {
  description = "Value that only becomes known once the previous link is done."
  type        = string
}

variable "create_delay" {
  type = string
}

variable "name_prefix" {
  type = string
}

resource "time_sleep" "wait" {
  count           = var.strategy == null ? 0 : 1
  create_duration = var.create_delay
  triggers = {
    memory_id = var.memory_id
    after     = var.after
  }
}

resource "aws_bedrockagentcore_memory_strategy" "this" {
  count               = var.strategy == null ? 0 : 1
  memory_id           = time_sleep.wait[0].triggers["memory_id"]
  name                = replace("${var.name_prefix}_${var.strategy.key}", "-", "_")
  type                = var.strategy.type
  description         = var.strategy.description
  namespace_templates = var.strategy.namespace_templates

  # The reflections namespace must be a prefix of the episodes namespace (spec 05).
  dynamic "reflection_configuration" {
    for_each = var.strategy.type == "EPISODIC" && length(var.strategy.reflection_namespace_templates) > 0 ? [1] : []
    content {
      namespace_templates = var.strategy.reflection_namespace_templates
    }
  }
}

output "done" {
  description = "Known once this link is created (or immediately for an empty slot)."
  value       = var.strategy == null ? var.after : aws_bedrockagentcore_memory_strategy.this[0].memory_strategy_id
}

output "strategy_id" {
  value = var.strategy == null ? null : aws_bedrockagentcore_memory_strategy.this[0].memory_strategy_id
}

output "previous" {
  description = "The value this link waited for (tests check the chain order)."
  value       = var.strategy == null ? null : time_sleep.wait[0].triggers["after"]
}
