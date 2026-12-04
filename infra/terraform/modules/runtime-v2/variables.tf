variable "name_prefix" {
  description = "Prefix for resource names. Hyphens become underscores in runtime names."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}

variable "kms_key_arn" {
  description = "Customer managed key for log groups and SSM SecureString configuration."
  type        = string
}

variable "runtimes" {
  description = <<-EOT
    AgentCore Runtime agents by key (for example supervisor, triage).
    container_uri: ECR image pinned by digest (@sha256:...) or by a version tag; never :latest.
    server_protocol: AGUI (Supervisor) or A2A (specialists); HTTP and MCP are also accepted.
    inbound_auth: jwt (Cognito bearer token) or iam (SigV4, for runtimes only other runtimes call).
    invokes: keys of other runtimes this one may call over A2A.
  EOT
  type = map(object({
    description                     = optional(string)
    container_uri                   = string
    server_protocol                 = string
    inbound_auth                    = optional(string, "iam")
    idle_session_timeout_seconds    = optional(number, 900)
    environment_variables           = optional(map(string), {})
    request_header_allowlist        = optional(list(string), ["Authorization", "X-Amzn-Bedrock-AgentCore-Runtime-Custom-Shield-Obo-Token"])
    bedrock_model_arns              = optional(list(string), [])
    invokes                         = optional(list(string), [])
    query_vectors                   = optional(bool, false)
    oauth2_credential_provider_arns = optional(list(string), [])
    oauth2_secret_arns              = optional(list(string), [])
    kms_sign_key_arns               = optional(list(string), [])
  }))

  validation {
    condition = alltrue([
      for r in values(var.runtimes) : can(regex("^[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com/[a-z0-9][a-z0-9._/-]*(@sha256:[0-9a-f]{64}|:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})$", r.container_uri))
      && !endswith(r.container_uri, ":latest")
    ])
    error_message = "container_uri must be an ECR image pinned by @sha256 digest or a version tag. :latest is not allowed."
  }
  validation {
    condition     = alltrue([for r in values(var.runtimes) : contains(["AGUI", "A2A", "HTTP", "MCP"], r.server_protocol)])
    error_message = "server_protocol must be AGUI, A2A, HTTP, or MCP."
  }
  validation {
    condition     = alltrue([for r in values(var.runtimes) : contains(["jwt", "iam"], r.inbound_auth)])
    error_message = "inbound_auth must be jwt or iam."
  }
  validation {
    condition     = alltrue([for r in values(var.runtimes) : r.idle_session_timeout_seconds >= 60 && r.idle_session_timeout_seconds <= 28800])
    error_message = "idle_session_timeout_seconds must be from 60 to 28800 (at most max_lifetime)."
  }
  # docs/PROJECT_CONTEXT.md: environment variables stay under 4 KB; larger configuration is in SSM.
  validation {
    condition = alltrue([
      for r in values(var.runtimes) : length(r.environment_variables) <= 50 && sum(concat([0], [for k, v in r.environment_variables : length(k) + length(v)])) <= 4096
    ])
    error_message = "Each runtime may have at most 50 environment variables and 4096 characters in total. Put larger configuration in SSM."
  }
  validation {
    condition     = alltrue(flatten([for k, r in var.runtimes : [for p in r.invokes : contains(keys(var.runtimes), p) && p != k]]))
    error_message = "invokes must name other runtimes of this module."
  }
  validation {
    condition     = alltrue(flatten([for r in values(var.runtimes) : [for a in r.bedrock_model_arns : !strcontains(a, "*")]]))
    error_message = "bedrock_model_arns must name models or inference profiles exactly, without wildcards."
  }
}

variable "max_lifetime_seconds" {
  description = "Runtime session max lifetime. 28800 (8 h) matches the Gateway session timeout and the Dogwood 8h window."
  type        = number
  default     = 28800

  validation {
    condition     = var.max_lifetime_seconds == 28800
    error_message = "max_lifetime must be 28800 (steering 10-iac-parity-cdk-tf); other values drift from the CDK stack."
  }
}

variable "private_vpc" {
  description = "Run the runtimes in a VPC instead of PUBLIC network mode. Null keeps PUBLIC."
  type = object({
    subnet_ids         = list(string)
    security_group_ids = list(string)
  })
  default = null

  validation {
    condition     = var.private_vpc == null || (length(try(var.private_vpc.subnet_ids, [])) > 0 && length(try(var.private_vpc.security_group_ids, [])) > 0)
    error_message = "private_vpc needs at least one subnet and one security group."
  }
}

variable "jwt_discovery_url" {
  description = "OIDC discovery URL for runtimes with inbound_auth = jwt."
  type        = string
}

variable "jwt_allowed_clients" {
  description = "Cognito app client IDs accepted by JWT runtimes."
  type        = list(string)

  validation {
    condition     = length(var.jwt_allowed_clients) > 0
    error_message = "At least one allowed client is required."
  }
}

variable "ssm_parameter_prefix" {
  description = "SSM path prefix for runtime configuration; each runtime reads <prefix>/<key>/*."
  type        = string
  default     = "/agentcore-shield"

  validation {
    condition     = startswith(var.ssm_parameter_prefix, "/") && !endswith(var.ssm_parameter_prefix, "/")
    error_message = "ssm_parameter_prefix must start with / and must not end with /."
  }
}

variable "guardrail_arn" {
  description = "Guardrail the agents apply. Null grants no ApplyGuardrail."
  type        = string
  default     = null
}

variable "vector_index_arn" {
  description = "S3 Vectors index that runtimes with query_vectors may query."
  type        = string
  default     = null
}

variable "create_shared_delivery_policy" {
  description = "Create the single CloudWatch Logs resource policy for vended log delivery."
  type        = bool
  default     = true
}

variable "extra_log_sources" {
  description = "Other AgentCore resources (Gateways, Memory) whose logs use the shared delivery setup. traces = true adds TRACES delivery to X-Ray."
  type = map(object({
    arn    = string
    traces = optional(bool, true)
  }))
  default = {}
}

variable "log_retention_days" {
  description = "Retention of the vended log groups."
  type        = number
  default     = 30
}
