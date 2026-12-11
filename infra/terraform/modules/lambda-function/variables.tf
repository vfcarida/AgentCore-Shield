variable "name" {
  description = "Function name. The log group and the role take the same name."
  type        = string
}

variable "description" {
  type    = string
  default = ""
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "package_file" {
  description = "Zip written by scripts/build_lambdas.py."
  type        = string
}

variable "handler" {
  description = "Handler from the build manifest."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer managed key for the log group and the function environment."
  type        = string
}

variable "environment" {
  description = "Environment variables. They hold settings only, never a secret."
  type        = map(string)
  default     = {}
}

variable "role_policies" {
  description = "Inline policies of the role by name (JSON). The names must be known at plan time."
  type        = map(string)
  default     = {}
}

variable "architecture" {
  type    = string
  default = "arm64"
  validation {
    condition     = contains(["arm64", "x86_64"], var.architecture)
    error_message = "architecture must be arm64 or x86_64."
  }
}

variable "timeout_seconds" {
  type    = number
  default = 15
  validation {
    condition     = var.timeout_seconds >= 3 && var.timeout_seconds <= 900
    error_message = "The timeout must be from 3 to 900 seconds."
  }
}

variable "memory_size_mb" {
  type    = number
  default = 512
  validation {
    condition     = var.memory_size_mb >= 128 && var.memory_size_mb <= 3008
    error_message = "memory_size_mb must be from 128 to 3008."
  }
}

variable "log_retention_days" {
  type    = number
  default = 30
  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a value that CloudWatch Logs accepts."
  }
}

variable "adot_layer_arn" {
  description = "ARN of the ADOT Lambda layer for Python (this Region and architecture). Null leaves tracing off."
  type        = string
  default     = null
  validation {
    condition     = var.adot_layer_arn == null || can(regex("^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:layer:[A-Za-z0-9_-]+:[0-9]+$", var.adot_layer_arn))
    error_message = "adot_layer_arn must be a Lambda layer version ARN (with the version number)."
  }
}

variable "adot_sampling_ratio" {
  type    = number
  default = 1
  validation {
    condition     = var.adot_sampling_ratio >= 0 && var.adot_sampling_ratio <= 1
    error_message = "adot_sampling_ratio must be from 0 to 1."
  }
}
