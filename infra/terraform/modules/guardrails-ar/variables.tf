variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
}

variable "tags" {
  description = "Tags for the aws resources."
  type        = map(string)
  default     = {}
}

variable "control_library_dir" {
  description = "Path to control-library/."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer managed key for the Guardrail and the Automated Reasoning policy."
  type        = string
}

variable "create_automated_reasoning_policy" {
  description = "Create the refund Automated Reasoning policy and attach its version to the Guardrail."
  type        = bool
  default     = true
}

variable "automated_reasoning_confidence_threshold" {
  description = "Confidence threshold for Automated Reasoning findings (0 to 1)."
  type        = number
  default     = 1

  validation {
    condition     = var.automated_reasoning_confidence_threshold >= 0 && var.automated_reasoning_confidence_threshold <= 1
    error_message = "The confidence threshold must be between 0 and 1."
  }
}
