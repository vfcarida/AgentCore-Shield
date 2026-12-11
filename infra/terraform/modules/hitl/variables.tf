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
  description = "SNS topic that notifies approvers."
  type        = string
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
