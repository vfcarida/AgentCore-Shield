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

variable "control_library_dir" {
  description = "Path to control-library/ (the state machine definition is rendered from it)."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer managed key for the table, the logs and the function environments."
  type        = string
}

variable "architecture" {
  type    = string
  default = "arm64"
  validation {
    condition     = contains(["arm64", "x86_64"], var.architecture)
    error_message = "architecture must be arm64 or x86_64."
  }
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

variable "approval_topic_arn" {
  description = "SNS topic that notifies approvers, when you have one. Null creates a topic of its own, encrypted with kms_key_arn, so approval details (amount, reason) do not go to the operational alerts."
  type        = string
  default     = null
}

variable "approver_emails" {
  description = "E-mail addresses subscribed to the topic that this module creates. Each one has to confirm the first message. Ignored when approval_topic_arn is given."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for e in var.approver_emails : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "approver_emails must be e-mail addresses."
  }
}

variable "approver_group" {
  description = "Cognito group whose members may decide approvals. The callback checks it besides the scope, because a Cognito scope belongs to the app client, not to a user."
  type        = string
  default     = "approvers"
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,128}$", var.approver_group))
    error_message = "approver_group must be a Cognito group name without white space."
  }
}

variable "approval_topic_kms_key_arn" {
  description = "Key of the topic when it differs from kms_key_arn."
  type        = string
  default     = null
}

variable "jwt_issuer" {
  description = "Issuer of the tokens the API accepts (the Cognito user pool)."
  type        = string
}

variable "jwt_audience" {
  description = "Client IDs the API accepts."
  type        = list(string)
  validation {
    condition     = length(var.jwt_audience) > 0
    error_message = "jwt_audience must name at least one client ID. An empty audience would accept any client."
  }
}

variable "resource_server_identifier" {
  description = "Cognito resource server that prefixes custom scopes."
  type        = string
  default     = "agentcore-shield"
}

variable "approver_scope" {
  type    = string
  default = "hitl:approve"
}

variable "tenant_claim" {
  type    = string
  default = "tenant_id"
}

variable "api_burst_limit" {
  type    = number
  default = 20
}

variable "api_rate_limit" {
  type    = number
  default = 10
}

variable "deletion_protection" {
  description = "Protect the table from deletion. Turn off only in a sandbox you intend to destroy (docs/TEARDOWN.md)."
  type        = bool
  default     = true
}
