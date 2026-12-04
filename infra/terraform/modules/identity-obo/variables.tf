variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}

variable "kms_key_arn" {
  description = "Customer managed key for the token vault."
  type        = string
}

variable "manage_token_vault_cmk" {
  description = "Set the default token vault to the customer managed key. Removing the resource does not revert the vault key."
  type        = bool
  default     = true
}

variable "workload_identities" {
  description = "Workload identities for callers that are not AgentCore Runtimes (Runtimes get one automatically)."
  type = map(object({
    allowed_return_urls = optional(list(string), [])
  }))
  default = {}

  validation {
    condition     = alltrue(flatten([for w in values(var.workload_identities) : [for u in w.allowed_return_urls : startswith(u, "https://")]]))
    error_message = "OAuth2 return URLs must be https."
  }
}

variable "credentials_mode" {
  description = "write_only: ephemeral Secrets Manager read into client_id_wo/client_secret_wo. external: client_secret_source = EXTERNAL."
  type        = string
  default     = "write_only"

  validation {
    condition     = contains(["write_only", "external"], var.credentials_mode)
    error_message = "credentials_mode must be write_only or external."
  }
}

variable "client_credentials_secret_arn" {
  description = "Secrets Manager secret (JSON) with the downstream OAuth client credentials. Required in both modes; no default on purpose."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:.+$", var.client_credentials_secret_arn))
    error_message = "client_credentials_secret_arn must be a Secrets Manager secret ARN."
  }
}

variable "client_id_json_key" {
  description = "JSON key of the client ID in the secret (write_only mode)."
  type        = string
  default     = "client_id"
}

variable "client_secret_json_key" {
  description = "JSON key of the client secret in the secret."
  type        = string
  default     = "client_secret"
}

variable "credentials_version" {
  description = "Version of the write-only credentials. Increase it to push rotated credentials."
  type        = number
  default     = 1
}

variable "external_client_id" {
  description = "Downstream OAuth client ID for external mode. A client ID is not a secret."
  type        = string
  default     = null
}

variable "client_authentication_method" {
  description = "Client authentication at the downstream token endpoint."
  type        = string
  default     = "CLIENT_SECRET_BASIC"

  validation {
    condition     = contains(["CLIENT_SECRET_BASIC", "CLIENT_SECRET_POST", "AWS_IAM_ID_TOKEN_JWT", "PRIVATE_KEY_JWT"], var.client_authentication_method)
    error_message = "client_authentication_method must be CLIENT_SECRET_BASIC, CLIENT_SECRET_POST, AWS_IAM_ID_TOKEN_JWT, or PRIVATE_KEY_JWT."
  }
}

variable "downstream_discovery_url" {
  description = "OIDC discovery URL of the downstream authorization server that issues the OBO tokens."
  type        = string

  validation {
    condition     = startswith(var.downstream_discovery_url, "https://") && endswith(var.downstream_discovery_url, "/.well-known/openid-configuration")
    error_message = "downstream_discovery_url must be an https URL ending in /.well-known/openid-configuration."
  }
}

variable "obo_grant_type" {
  description = "TOKEN_EXCHANGE (RFC 8693, the SDK default) or JWT_AUTHORIZATION_GRANT (RFC 7523)."
  type        = string
  default     = "TOKEN_EXCHANGE"

  validation {
    condition     = contains(["TOKEN_EXCHANGE", "JWT_AUTHORIZATION_GRANT"], var.obo_grant_type)
    error_message = "obo_grant_type must be TOKEN_EXCHANGE or JWT_AUTHORIZATION_GRANT."
  }
}

variable "actor_token_content" {
  description = "Actor token for TOKEN_EXCHANGE: NONE, M2M, or AWS_IAM_ID_TOKEN_JWT."
  type        = string
  default     = "NONE"

  validation {
    condition     = contains(["NONE", "M2M", "AWS_IAM_ID_TOKEN_JWT"], var.actor_token_content)
    error_message = "actor_token_content must be NONE, M2M, or AWS_IAM_ID_TOKEN_JWT."
  }
}

variable "actor_token_scopes" {
  description = "Scopes of the M2M actor token."
  type        = list(string)
  default     = []
}
