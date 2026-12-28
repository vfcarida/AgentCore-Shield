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
  description = "Customer managed key of the tables, the logs and the function environment."
  type        = string
}

variable "memory_id" {
  description = "ID of the AgentCore Memory to erase from."
  type        = string
}

variable "memory_arn" {
  description = "ARN of that Memory. The role may call the erasure operations on this one resource."
  type        = string
}

variable "baseline_table_name" {
  description = "The memory guard's baseline table (module lambdas)."
  type        = string
}

variable "baseline_table_arn" {
  type = string
}

variable "rate_table_name" {
  description = "The memory guard's write-rate table (module lambdas)."
  type        = string
}

variable "rate_table_arn" {
  type = string
}

variable "approvals_table_name" {
  description = "The approvals table of the human approval workflow, or null when it is not deployed."
  type        = string
  default     = null
}

variable "approvals_table_arn" {
  type    = string
  default = null
}

variable "approvals_mode" {
  description = "anonymize replaces the person's identifier in approval records with a one-way marker and keeps the records (they are the record of a payment decision). keep leaves them as they are."
  type        = string
  default     = "anonymize"
  validation {
    condition     = contains(["anonymize", "keep"], var.approvals_mode)
    error_message = "approvals_mode must be anonymize or keep."
  }
}

variable "namespace_template" {
  description = "The memory namespace template of the memory guard (NAMESPACE_TEMPLATE). The erasure and the guard must agree on it."
  type        = string
  default     = "/tenants/{tenantId}/actors/{actorId}/"
  validation {
    condition     = startswith(var.namespace_template, "/") && endswith(var.namespace_template, "/")
    error_message = "namespace_template must start and end with a slash."
  }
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
  description = "A person with a long history needs time: every event is one call."
  type        = number
  default     = 300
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

variable "deletion_protection" {
  description = "Protect the table from deletion. Turn off only in a sandbox you intend to destroy (docs/TEARDOWN.md)."
  type        = bool
  default     = true
}
