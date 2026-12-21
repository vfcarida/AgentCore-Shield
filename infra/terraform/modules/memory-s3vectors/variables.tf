variable "name_prefix" {
  description = "Prefix for resource names. Hyphens become underscores in Memory and strategy names."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}

variable "control_library_dir" {
  description = "Path to control-library/."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer managed key for the Memory and the vector bucket (full ARN)."
  type        = string
}

variable "memory_description" {
  description = "Memory description."
  type        = string
  default     = "AgentCore Shield episodic incident memory"
}

variable "event_expiry_days" {
  description = "Days before raw Memory events expire (7 to 365)."
  type        = number
  default     = 30

  validation {
    condition     = var.event_expiry_days >= 7 && var.event_expiry_days <= 365 && floor(var.event_expiry_days) == var.event_expiry_days
    error_message = "event_expiry_days must be a whole number from 7 to 365."
  }
}

variable "memory_execution_role_arn" {
  description = "Role the Memory service assumes. Needed only for CUSTOM strategies with model processing."
  type        = string
  default     = null
}

variable "namespace_keys" {
  description = "Custom namespace keys and their value patterns (spec 05: tenantid, lowercase). Non-empty keys require the awscc Memory resource."
  type = list(object({
    key           = string
    regex_pattern = string
  }))
  default = [{ key = "tenantid", regex_pattern = "^[a-z0-9][a-z0-9-]{0,62}$" }]

  validation {
    condition = alltrue([
      for k in var.namespace_keys : can(regex("^[a-z][a-z0-9]*$", k.key)) && length(k.regex_pattern) >= 1 && length(k.regex_pattern) <= 64
    ])
    error_message = "Namespace keys must match [a-z][a-z0-9]* (the service lowercases keys) and patterns must be 1 to 64 characters."
  }
}

variable "strategies" {
  description = "Memory strategies by key, created one at a time in key order (at most 6 per Memory)."
  type = map(object({
    type                           = string
    description                    = optional(string)
    namespace_templates            = list(string)
    reflection_namespace_templates = optional(list(string), [])
  }))
  default = {
    episodic = {
      type                           = "EPISODIC"
      description                    = "Incident episodes per tenant, actor, and session"
      namespace_templates            = ["/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/"]
      reflection_namespace_templates = ["/tenants/{tenantid}/actors/{actorId}/"]
    }
  }

  validation {
    condition     = length(var.strategies) <= 6
    error_message = "A Memory holds at most 6 strategies."
  }
  validation {
    condition = alltrue(flatten([
      for s in values(var.strategies) : [
        for t in concat(s.namespace_templates, s.reflection_namespace_templates) : startswith(t, "/") && endswith(t, "/")
      ]
    ]))
    error_message = "Namespace templates must start and end with / (docs/PROJECT_CONTEXT.md)."
  }
  validation {
    condition = alltrue(flatten([
      for s in values(var.strategies) : [
        for r in s.reflection_namespace_templates : anytrue([for e in s.namespace_templates : startswith(e, r)])
      ]
    ]))
    error_message = "Each reflection namespace must be a prefix of an episodes namespace (spec 05)."
  }
  validation {
    condition     = alltrue([for s in values(var.strategies) : contains(["SEMANTIC", "SUMMARIZATION", "USER_PREFERENCE", "EPISODIC", "CUSTOM"], s.type)])
    error_message = "Strategy type must be SEMANTIC, SUMMARIZATION, USER_PREFERENCE, EPISODIC, or CUSTOM."
  }
}

variable "strategy_creation_delay" {
  description = "Wait between strategy creations, to avoid concurrent-update errors on the Memory."
  type        = string
  default     = "30s"

  validation {
    condition     = can(regex("^[0-9]+(s|m)$", var.strategy_creation_delay))
    error_message = "strategy_creation_delay is a duration such as 30s or 2m."
  }
}

variable "attach_gateway_only_policy" {
  description = "Attach the control-library resource policy that limits Memory data access to the Gateway."
  type        = bool
  default     = true
}

variable "memory_gateway_arn" {
  description = "ARN of the Gateway that hosts the Memory connector (the HTTP Gateway)."
  type        = string
  default     = null
}

variable "memory_gateway_role_arn" {
  description = "Execution role ARN of that Gateway."
  type        = string
  default     = null
}

variable "vector_bucket_name" {
  description = "S3 Vectors bucket name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.vector_bucket_name))
    error_message = "vector_bucket_name must be 3 to 63 lowercase letters, digits, or hyphens."
  }
}

variable "vector_index_name" {
  description = "S3 Vectors index name."
  type        = string
  default     = "shield-rag"
}

variable "index_mode" {
  description = "S3 Vectors index mode set as the bucket default before the index is created."
  type        = string
  default     = "ENHANCED"
}

variable "set_index_mode_with_aws_cli" {
  description = "Run `aws s3vectors put-vector-bucket-default-index-mode` during apply (no provider exposes index mode)."
  type        = bool
  default     = true
}

variable "non_filterable_metadata_keys" {
  description = "Metadata keys stored but not filterable. Must match s3_vectors_rag.NON_FILTERABLE_KEYS."
  type        = list(string)
  default     = ["text", "sourceUri"]
}

variable "vector_reader_role_arns" {
  description = "Roles that may query vectors (the agent runtime roles)."
  type        = list(string)
  default     = []
}

variable "vector_writer_role_arns" {
  description = "Roles that may write vectors (the seeding role). At least one is required."
  type        = list(string)

  validation {
    condition     = length(var.vector_writer_role_arns) > 0
    error_message = "Set at least one writer role, or the bucket policy denies every vector write."
  }
}

variable "force_destroy" {
  description = "Let destroy delete the bucket with its objects and versions. Only for a sandbox (docs/TEARDOWN.md)."
  type        = bool
  default     = false
}
