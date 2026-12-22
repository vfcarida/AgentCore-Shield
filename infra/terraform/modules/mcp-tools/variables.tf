variable "name_prefix" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "package_dir" {
  description = "Directory written by scripts/build_lambdas.py."
  type        = string
}

variable "kms_key_arn" {
  type = string
}

variable "approvals_table_name" {
  description = "Approvals table of the hitl module."
  type        = string
}

variable "approvals_table_arn" {
  type = string
}

variable "architecture" {
  type    = string
  default = "arm64"
  validation {
    condition     = contains(["arm64", "x86_64"], var.architecture)
    error_message = "architecture must be arm64 or x86_64."
  }
}

variable "timeout_seconds" {
  type    = number
  default = 15
}

variable "memory_size_mb" {
  type    = number
  default = 512
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "adot_layer_arn" {
  type    = string
  default = null
}

variable "adot_sampling_ratio" {
  type    = number
  default = 1
}

variable "guardrail_arn" {
  description = "Guardrail with the Automated Reasoning refund policy, for policy-auditor___check_claim_compliance. Null: the check answers 503."
  type        = string
  default     = null
}

variable "guardrail_version" {
  description = "Pinned guardrail version. Needed when guardrail_arn is set."
  type        = string
  default     = null
  validation {
    condition     = (var.guardrail_arn == null) == (var.guardrail_version == null)
    error_message = "guardrail_arn and guardrail_version are set together."
  }
}

variable "enable_adversarial_fixtures" {
  description = "Serve the adversarial tool outputs of the red-team fixtures (ADVERSARIAL_FIXTURES=enabled). Only for a red-team stack."
  type        = bool
  default     = false
}

variable "guardrail_profile_id" {
  description = "Cross-Region guardrail profile of the guardrail (for example us.guardrail.v1:0), or null. ApplyGuardrail needs the permission on it in every destination Region."
  type        = string
  default     = null
}

variable "automated_reasoning_policy_version_arn" {
  description = "Versioned Automated Reasoning policy ARN of the guardrail, or null. ApplyGuardrail needs bedrock:InvokeAutomatedReasoningPolicy on it."
  type        = string
  default     = null
}
