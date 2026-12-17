variable "name_prefix" {
  description = "Stack prefix. The canary is named <prefix>-gw-canary, and Synthetics limits a canary name to 21 characters."
  type        = string
  validation {
    condition     = length("${var.name_prefix}-gw-canary") <= 21
    error_message = "name_prefix must be at most 10 characters: a canary name is limited to 21."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "package_file" {
  description = "Zip written by scripts/build_canary.py."
  type        = string
}

variable "gateway_url" {
  description = "URL of the MCP Gateway to probe (module gateway-policy output mcp_gateway_url). The canary refuses any other host."
  type        = string
  validation {
    condition     = can(regex("^https://[a-z0-9][a-z0-9-]{0,62}\\.gateway\\.bedrock-agentcore\\.[a-z0-9-]{1,32}\\.amazonaws\\.com(/[A-Za-z0-9/_-]*)?$", var.gateway_url))
    error_message = "gateway_url must be an https AgentCore Gateway URL."
  }
}

variable "alarm_topic_arn" {
  description = "SNS topic that the alarm notifies. The topic policy must allow alarms named <prefix>-* (the alerts topic does)."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer managed key for the artifact bucket."
  type        = string
}

variable "schedule_minutes" {
  description = "How often the canary runs."
  type        = number
  default     = 5
  validation {
    condition     = var.schedule_minutes >= 1 && var.schedule_minutes <= 60 && floor(var.schedule_minutes) == var.schedule_minutes
    error_message = "schedule_minutes must be a whole number from 1 to 60."
  }
}

variable "latency_ms" {
  description = "A run fails when the Gateway takes longer than this to answer. This is the time of one request, measured by the script."
  type        = number
  default     = 2000
  validation {
    condition     = var.latency_ms >= 100 && var.latency_ms <= 30000
    error_message = "latency_ms must be from 100 to 30000."
  }
}

variable "success_threshold_pct" {
  description = "The alarm fires when the success percentage of the runs is below this for two periods in a row."
  type        = number
  default     = 90
  validation {
    condition     = var.success_threshold_pct > 0 && var.success_threshold_pct <= 100
    error_message = "success_threshold_pct must be above 0 and at most 100."
  }
}

variable "timeout_seconds" {
  description = "Time limit of one run."
  type        = number
  default     = 60
  validation {
    condition     = var.timeout_seconds >= 3 && var.timeout_seconds <= 840
    error_message = "timeout_seconds must be from 3 to 840."
  }
}

variable "memory_size_mb" {
  type    = number
  default = 1024
  validation {
    condition     = var.memory_size_mb % 64 == 0 && var.memory_size_mb <= 3008
    error_message = "memory_size_mb must be a multiple of 64, at most 3008."
  }
}

variable "artifact_retention_days" {
  description = "Days that run artifacts stay in the bucket."
  type        = number
  default     = 30
  validation {
    condition     = var.artifact_retention_days >= 1
    error_message = "artifact_retention_days must be at least 1."
  }
}
