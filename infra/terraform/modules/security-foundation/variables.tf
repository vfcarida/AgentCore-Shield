variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,20}$", var.name_prefix))
    error_message = "name_prefix must be 3 to 21 lowercase letters, digits, or hyphens, starting with a letter."
  }
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}

variable "cognito_domain_prefix" {
  description = "Cognito Hosted UI domain prefix (globally unique per Region)."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", var.cognito_domain_prefix)) && !can(regex("aws|amazon|cognito", var.cognito_domain_prefix))
    error_message = "cognito_domain_prefix must be lowercase letters, digits, and hyphens, and must not contain aws, amazon, or cognito."
  }
}

variable "mfa_configuration" {
  description = "ON makes every user set up a TOTP authenticator at the first sign-in. OPTIONAL lets users choose. Cognito sets this for the whole pool: it cannot be required for one group only, so with ON the approvers and everyone else use MFA."
  type        = string
  default     = "ON"
  validation {
    condition     = contains(["ON", "OPTIONAL"], var.mfa_configuration)
    error_message = "mfa_configuration must be ON or OPTIONAL. There is no OFF: the approvals of payments depend on who signed in."
  }
}

variable "cognito_deletion_protection" {
  description = "Protect the user pool from deletion."
  type        = bool
  default     = true
}

variable "resource_server_identifier" {
  description = "Cognito resource server identifier; custom scopes become <identifier>/<scope>."
  type        = string
  default     = "agentcore-shield"
}

variable "oauth_scopes" {
  description = "Custom scopes and their descriptions. The Cedar policies match on the scope text (for example finance:refund)."
  type        = map(string)
  default = {
    "agents:invoke"          = "Invoke the AgentCore Shield agents"
    "triage:read"            = "Classify claims and search runbooks"
    "policy-audit:review"    = "Check claims against policy and approve them"
    "memory-forensics:read"  = "Read memory events and quarantined records"
    "memory-forensics:write" = "Write investigation notes to memory"
    "finance:refund"         = "Request refunds through the finance tools"
    "finance:disburse"       = "Pay approved claims through the finance tools"
    "hitl:approve"           = "Decide human approvals of payments of 250 USD or more (never your own request)"
  }
}

variable "approver_group_name" {
  description = "Cognito group for the people who may decide human approvals. Put users in it on purpose; the approval API refuses everyone else."
  type        = string
  default     = "approvers"
  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]{1,128}$", var.approver_group_name))
    error_message = "approver_group_name must be a Cognito group name without white space."
  }
}

variable "enable_demo_scopes" {
  description = "Also issue the three scopes that the demo tools check: public-issue:read, private-repo:write and customer-db:read (finding F2). Off by default, so a deployment grants them on purpose. Turn it on for the Playground demo and the red-team stack."
  type        = bool
  default     = false
}

variable "callback_urls" {
  description = "Hosted UI callback URLs (the Playground /api/auth/callback). https only."
  type        = list(string)

  validation {
    condition     = length(var.callback_urls) > 0 && alltrue([for u in var.callback_urls : startswith(u, "https://")])
    error_message = "callback_urls must be a non-empty list of https URLs."
  }
}

variable "logout_urls" {
  description = "Hosted UI sign-out URLs. https only."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for u in var.logout_urls : startswith(u, "https://")])
    error_message = "logout_urls must be https URLs."
  }
}

variable "monthly_budget_usd" {
  description = "Monthly cost budget in USD for resources tagged with the cost allocation tag."
  type        = number
  default     = 50

  validation {
    condition     = var.monthly_budget_usd > 0
    error_message = "monthly_budget_usd must be positive."
  }
}

variable "cost_allocation_tag_key" {
  description = "Cost allocation tag key that scopes the budget (activate it in Billing first)."
  type        = string
  default     = "project"
}

variable "cost_allocation_tag_value" {
  description = "Cost allocation tag value that scopes the budget."
  type        = string
  default     = "agentcore-shield"
}

variable "alert_emails" {
  description = "Email addresses for budget and cost anomaly alerts. Empty disables notifications."
  type        = list(string)
  default     = []
}

variable "create_anomaly_monitor" {
  description = "Create the AWS-services anomaly monitor (one per account is allowed)."
  type        = bool
  default     = true
}

variable "existing_anomaly_monitor_arn" {
  description = "ARN of an existing anomaly monitor, used when create_anomaly_monitor is false."
  type        = string
  default     = null
}

variable "anomaly_threshold_usd" {
  description = "Total anomaly impact in USD that triggers an alert."
  type        = number
  default     = 10
}

variable "kms_deletion_window_days" {
  description = "Days a destroyed key waits in PendingDeletion before it is deleted (7 to 30). Until then it can be recovered."
  type        = number
  default     = 30
  validation {
    condition     = var.kms_deletion_window_days >= 7 && var.kms_deletion_window_days <= 30 && floor(var.kms_deletion_window_days) == var.kms_deletion_window_days
    error_message = "kms_deletion_window_days must be a whole number from 7 to 30."
  }
}

variable "alert_on_policy_changes" {
  description = "Send an alert when a Gateway, policy or policy engine is changed (EventBridge rule on the CloudTrail management events)."
  type        = bool
  default     = true
}

variable "tenant_claim_trigger_enabled" {
  description = "Attach tenant_claim_lambda_arn as the pre token generation trigger. A known boolean, because the ARN may be unknown at plan time."
  type        = bool
  default     = false
}

variable "tenant_claim_lambda_arn" {
  description = "Pre token generation Lambda (event version V2_0) that copies custom:tenant_id into the access token as tenant_id. Without it, Cognito tokens carry no tenant and every tenant-scoped tool call is denied."
  type        = string
  default     = null
  validation {
    condition     = var.tenant_claim_lambda_arn == null || can(regex("^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+$", var.tenant_claim_lambda_arn))
    error_message = "tenant_claim_lambda_arn must be an unqualified Lambda function ARN."
  }
}
