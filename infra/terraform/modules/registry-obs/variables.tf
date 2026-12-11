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
  description = "Customer managed key for registry content. Changing it replaces the registry."
  type        = string
}

variable "persona_principals" {
  description = "IAM principal ARNs allowed to assume each persona role (Admin, Publisher, Curator, Consumer). Omit a persona to skip its role. Keep each persona with different people."
  type        = map(list(string))
  default     = {}

  validation {
    condition     = alltrue([for k in keys(var.persona_principals) : contains(["Admin", "Publisher", "Curator", "Consumer"], k)])
    error_message = "Persona keys must be Admin, Publisher, Curator, or Consumer."
  }
  validation {
    condition     = alltrue(flatten([for v in values(var.persona_principals) : [for a in v : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)/.+$", a))]]))
    error_message = "Persona principals must be IAM role or user ARNs (no account roots, no wildcards)."
  }
  validation {
    condition     = length(flatten(values(var.persona_principals))) == length(distinct(flatten(values(var.persona_principals))))
    error_message = "A principal may hold only one persona; separation of duties is the point of the personas."
  }
}

variable "publisher_lambda_arn" {
  description = "ARN of the deployed registry publisher Lambda. Null skips the schedule."
  type        = string
  default     = null
}

variable "publisher_schedule" {
  description = "EventBridge schedule for the publisher."
  type        = string
  default     = "rate(15 minutes)"
}
variable "enable_publisher" {
  description = "Create the publisher schedule. Null means: when publisher_lambda_arn is set. Set it explicitly (true) when the Lambda is created in the same apply and so its ARN is unknown at plan time."
  type        = bool
  default     = null
}
