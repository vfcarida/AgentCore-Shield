variable "name_prefix" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "retention_days" {
  description = "Days that Object Lock keeps every log file. Nobody can delete or overwrite a file before then (see object_lock_mode for who can)."
  type        = number
  default     = 90
  validation {
    condition     = var.retention_days >= 1 && var.retention_days <= 3650
    error_message = "retention_days must be from 1 to 3650."
  }
}

variable "object_lock_mode" {
  description = "GOVERNANCE lets a principal with s3:BypassGovernanceRetention delete before the date (this module denies that to everyone except bypass_principal_arns). COMPLIANCE lets nobody, not even the root user, and cannot be shortened or undone: a mistake costs retention_days of storage and the bucket cannot be removed. Start with GOVERNANCE."
  type        = string
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "bypass_principal_arns" {
  description = "IAM principals that may use s3:BypassGovernanceRetention on the bucket. Empty means nobody. Only matters with GOVERNANCE."
  type        = list(string)
  default     = []
}

variable "expire_after_days" {
  description = "Days after which files are deleted. Null means retention_days. It cannot be shorter than retention_days."
  type        = number
  default     = null
  validation {
    condition     = var.expire_after_days == null || var.expire_after_days >= var.retention_days
    error_message = "expire_after_days cannot be shorter than retention_days: a locked file cannot be deleted before its date."
  }
}

variable "include_management_events" {
  description = "Record management events (IAM, KMS, Terraform and console changes). A second trail that records them is billed, and an organization trail may already have them."
  type        = bool
  default     = true
}

variable "data_event_resource_types" {
  description = "CloudTrail data event resource types to record (resources.type). The default covers the Gateway, Memory, Runtime, policy engine, guardrails and model calls this stack makes. Data events are billed per event: an empty list records none."
  type        = list(string)
  default = [
    "AWS::BedrockAgentCore::Gateway",
    "AWS::BedrockAgentCore::Memory",
    "AWS::BedrockAgentCore::Runtime",
    "AWS::BedrockAgentCore::PolicyEngine",
    "AWS::Bedrock::Guardrail",
    "AWS::Bedrock::Model",
  ]
  validation {
    condition     = alltrue([for t in var.data_event_resource_types : can(regex("^AWS::[A-Za-z0-9]+::[A-Za-z0-9]+$", t))])
    error_message = "Each data event resource type looks like AWS::Service::Resource."
  }
}

variable "is_multi_region_trail" {
  description = "Record events of every Region. The Bedrock and AgentCore calls of this stack are in its own Region, so the default is false."
  type        = bool
  default     = false
}

variable "key_deletion_window_days" {
  type    = number
  default = 30
}
