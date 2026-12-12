variable "name_prefix" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "gateway_arn" {
  description = "ARN of the MCP Gateway. AgentCore publishes its metrics with this ARN as the Resource dimension."
  type        = string
}

variable "alarm_topic_arn" {
  description = "SNS topic for the burn-rate and latency alarms."
  type        = string
}

variable "function_names" {
  description = "Names of the Lambda functions to show (interceptors, tools, approval, publisher). Must be known at plan time."
  type        = list(string)
  default     = []
}

variable "include_hitl" {
  description = "Show the approval state machine and API. Set it when state_machine_arn and approval_api_id are given."
  type        = bool
  default     = false
}

variable "state_machine_arn" {
  type    = string
  default = null
}

variable "approval_api_id" {
  type    = string
  default = null
}

variable "availability_target_pct" {
  description = "Availability SLO in percent. The error budget is 100 minus this."
  type        = number
  default     = 99.9
  validation {
    condition     = var.availability_target_pct > 90 && var.availability_target_pct < 100
    error_message = "availability_target_pct must be above 90 and below 100."
  }
}

variable "latency_slo_ms" {
  description = "Latency SLO: p99 of the Gateway request duration, in milliseconds."
  type        = number
  default     = 1000
  validation {
    condition     = var.latency_slo_ms > 0
    error_message = "latency_slo_ms must be positive."
  }
}

variable "fast_burn_rate" {
  description = "Burn rate that pages within about an hour (1 hour and 5 minute windows). 14.4 spends 2 percent of a 30-day budget in an hour."
  type        = number
  default     = 14.4
}

variable "slow_burn_rate" {
  description = "Burn rate that warns within about six hours (6 hour and 30 minute windows). 6 spends 5 percent of a 30-day budget in six hours."
  type        = number
  default     = 6
}
variable "include_policy" {
  description = "Create the policy-denials alarm. Needs policy_engine_id."
  type        = bool
  default     = false
}

variable "policy_engine_id" {
  description = "Identifier of the AgentCore policy engine. AgentCore publishes DenyDecisions with it as the PolicyEngine dimension."
  type        = string
  default     = null
}

variable "policy_deny_dimensions" {
  description = "Dimensions of the DenyDecisions metric, when your account publishes another combination than OperationName and PolicyEngine (check CloudWatch, All metrics, AWS/Bedrock-AgentCore). Null uses OperationName = AuthorizeAction and the policy engine."
  type        = map(string)
  default     = null
}

variable "policy_deny_threshold" {
  description = "Denied tool calls in 5 minutes, for 2 periods in a row, that count as a security event. Some denials are normal; set it above your usual rate."
  type        = number
  default     = 10
  validation {
    condition     = var.policy_deny_threshold > 0
    error_message = "policy_deny_threshold must be positive."
  }
}

variable "drift_alarm_name" {
  description = "Name of the drift alarm of security-foundation. The security alarm includes it. That alarm also notifies on its own."
  type        = string
  default     = null
}

variable "include_agentcore_layers" {
  description = "Show the AgentCore Runtime, Memory and Policy widgets. They search the namespace by metric name and by the stack prefix, so they do not depend on the dimension sets, and they cover every resource of that kind whose name starts with the prefix."
  type        = bool
  default     = true
}

variable "alarm_on_no_traffic" {
  description = "Alarm when the Gateway has no requests, or its metrics do not arrive with the Resource dimension. Off by default, because a quiet Gateway is not an outage."
  type        = bool
  default     = false
}

variable "no_traffic_minutes" {
  description = "Minutes without a request before the no-traffic alarm fires. A multiple of 5, from 5 to 1440."
  type        = number
  default     = 60
  validation {
    condition     = var.no_traffic_minutes >= 5 && var.no_traffic_minutes <= 1440 && var.no_traffic_minutes % 5 == 0
    error_message = "no_traffic_minutes must be a multiple of 5, from 5 to 1440."
  }
}
