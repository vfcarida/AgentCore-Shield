variable "name_prefix" {
  description = "Prefix for resource names."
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

variable "policy_artifact_ids" {
  description = "Catalog policy artifacts to load into the policy engine."
  type        = list(string)
  default     = ["refund-abac", "tenant-and-scope-isolation", "mcp-io-guardrails", "disburse-only-approved"]
}

variable "kms_key_arn" {
  description = "Customer managed key for the Gateways, the policy engine, and the tool schema bucket."
  type        = string
}

variable "jwt_discovery_url" {
  description = "OIDC discovery URL of the Cognito user pool."
  type        = string

  validation {
    condition     = startswith(var.jwt_discovery_url, "https://") && endswith(var.jwt_discovery_url, "/.well-known/openid-configuration")
    error_message = "jwt_discovery_url must be an https URL ending in /.well-known/openid-configuration."
  }
}

variable "jwt_allowed_clients" {
  description = "Cognito app client IDs whose tokens the Gateways accept."
  type        = list(string)

  validation {
    condition     = length(var.jwt_allowed_clients) > 0
    error_message = "At least one allowed client is required; an empty list would accept any client of the pool."
  }
}

variable "mcp_supported_versions" {
  description = "MCP protocol versions the MCP Gateway accepts."
  type        = list(string)
  default     = ["2025-06-18", "2025-03-26"]
}

variable "session_timeout_seconds" {
  description = "MCP session timeout (900 to 28800). 28800 matches the Runtime max_lifetime."
  type        = number
  default     = 28800

  validation {
    condition     = var.session_timeout_seconds >= 900 && var.session_timeout_seconds <= 28800
    error_message = "session_timeout_seconds must be from 900 to 28800."
  }
}

variable "request_interceptor_lambda_arn" {
  description = "REQUEST interceptor: the request-pipeline Lambda (memory poisoning guard + schema pin guard)."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+(:[A-Za-z0-9_$-]+)?$", var.request_interceptor_lambda_arn))
    error_message = "request_interceptor_lambda_arn must be a Lambda function ARN."
  }
}

variable "response_interceptor_lambda_arn" {
  description = "RESPONSE interceptor: the response-pii-scrubber Lambda."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+(:[A-Za-z0-9_$-]+)?$", var.response_interceptor_lambda_arn))
    error_message = "response_interceptor_lambda_arn must be a Lambda function ARN."
  }
}

variable "mcp_lambda_targets" {
  description = "MCP Lambda tool targets by target name (for example finance-tools). tool_schema_file is a JSON array of tool definitions."
  type = map(object({
    lambda_arn       = string
    tool_schema_file = string
    description      = optional(string)
  }))
  default = {}

  validation {
    condition     = alltrue([for k in keys(var.mcp_lambda_targets) : can(regex("^([0-9a-zA-Z][-]?){1,100}$", k)) && !strcontains(k, "___")])
    error_message = "Target names must match the Gateway pattern and must not contain ___ (the tool name separator)."
  }
}

variable "hitl_state_machine_arn" {
  description = "Pinned ARN of the HITL Step Functions state machine (.waitForTaskToken). Null skips the connector target."
  type        = string
  default     = null

  validation {
    condition     = var.hitl_state_machine_arn == null || can(regex("^arn:aws[a-z-]*:states:[a-z0-9-]+:[0-9]{12}:stateMachine:[A-Za-z0-9_-]+$", var.hitl_state_machine_arn))
    error_message = "hitl_state_machine_arn must be an unqualified state machine ARN (pinned, not an alias or version)."
  }
}

variable "enable_hitl_target" {
  description = "Create the HITL connector target. Null means: when hitl_state_machine_arn is set. Set it explicitly (true) when the ARN is created in the same apply and so unknown at plan time."
  type        = bool
  default     = null
}

variable "create_http_gateway" {
  description = "Create the HTTP Gateway for Runtime targets and the Memory connector."
  type        = bool
  default     = true
}

variable "runtime_targets" {
  description = "AgentCore Runtime agents exposed through the HTTP Gateway, by target name."
  type = map(object({
    runtime_arn = string
    qualifier   = optional(string, "DEFAULT")
    description = optional(string)
  }))
  default = {}

  validation {
    condition     = alltrue([for t in values(var.runtime_targets) : can(regex("^arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:runtime/[A-Za-z0-9_-]+$", t.runtime_arn))])
    error_message = "runtime_arn must be an AgentCore Runtime ARN."
  }
}

variable "memory_arn" {
  description = "Memory ARN the HTTP Gateway role may read and write through the Memory connector."
  type        = string
  default     = null
}

variable "force_destroy" {
  description = "Let destroy delete the bucket with its objects and versions. Only for a sandbox (docs/TEARDOWN.md)."
  type        = bool
  default     = false
}
