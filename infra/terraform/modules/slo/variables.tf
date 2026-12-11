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