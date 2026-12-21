variable "name_prefix" {
  description = "Prefix for the policy name."
  type        = string
}

variable "tags" {
  description = "Tags for the policy."
  type        = map(string)
  default     = {}
}

variable "control_library_dir" {
  description = "Path to control-library/."
  type        = string
}

variable "approved_mcp_service_principal" {
  description = "The one AWS MCP service principal allowed to act for principals (value of aws:CalledViaAWSMCP), for example aws-mcp.amazonaws.com."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)*\\.amazonaws\\.com$", var.approved_mcp_service_principal))
    error_message = "approved_mcp_service_principal must be an AWS service principal such as aws-mcp.amazonaws.com."
  }
}

variable "target_ids" {
  description = "Root, OU, or account IDs to attach the SCP to. Empty creates the policy without attaching it."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for t in var.target_ids : can(regex("^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|[0-9]{12})$", t))])
    error_message = "target_ids must be root (r-...), OU (ou-...), or 12-digit account IDs."
  }
}

variable "policy_admin_principal_arn" {
  description = "Creates the policy-mode guard SCP when set: only this principal (an ARN, or an ArnLike pattern such as arn:aws:iam::*:role/shield-deployer) may update or delete Gateways, policies and policy engines. Use the role that runs Terraform. Null creates no guard."
  type        = string
  default     = null
  validation {
    condition     = var.policy_admin_principal_arn == null || can(regex("^arn:aws[a-z-]*:iam::([0-9]{12}|\\*):(role|user)/[A-Za-z0-9+=,.@_/*-]+$", var.policy_admin_principal_arn))
    error_message = "policy_admin_principal_arn must be an IAM role or user ARN (the account may be *)."
  }
}
