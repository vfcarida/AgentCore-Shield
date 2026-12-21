variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = {}
}

variable "package_dir" {
  description = "Directory written by scripts/build_lambdas.py: the function zips, pins.json and manifest.json."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer managed key for the tables, the log groups and the function environments."
  type        = string
}

variable "alert_topic_arn" {
  description = "SNS topic that receives the guards' DENY alerts (security-foundation alerts topic)."
  type        = string
}

variable "alert_topic_kms_key_arn" {
  description = "Key of the alert topic, so the guards may publish to it. Defaults to kms_key_arn."
  type        = string
  default     = null
}

variable "gateway_name" {
  description = "Name of the MCP Gateway. The request interceptor finds the Gateway by name, because the Lambda must exist before the Gateway that calls it."
  type        = string
}

variable "architecture" {
  description = "Function architecture. It must match the build (scripts/build_lambdas.py --arch) and the ADOT layer."
  type        = string
  default     = "arm64"
  validation {
    condition     = contains(["arm64", "x86_64"], var.architecture)
    error_message = "architecture must be arm64 or x86_64."
  }
}

variable "log_retention_days" {
  description = "Retention of the function log groups."
  type        = number
  default     = 30
  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
    error_message = "log_retention_days must be a value that CloudWatch Logs accepts."
  }
}

variable "request_interceptor_timeout_seconds" {
  description = "Timeout of the request interceptor (the pin guard, then a Titan embedding for memory writes)."
  type        = number
  default     = 15
  validation {
    condition     = var.request_interceptor_timeout_seconds >= 3 && var.request_interceptor_timeout_seconds <= 60
    error_message = "The timeout must be from 3 to 60 seconds."
  }
}

variable "response_interceptor_timeout_seconds" {
  description = "Timeout of the response interceptor."
  type        = number
  default     = 10
  validation {
    condition     = var.response_interceptor_timeout_seconds >= 3 && var.response_interceptor_timeout_seconds <= 60
    error_message = "The timeout must be from 3 to 60 seconds."
  }
}

variable "memory_size_mb" {
  description = "Memory of each function. More memory also means more CPU, which shortens the cold start."
  type        = number
  default     = 512
  validation {
    condition     = var.memory_size_mb >= 128 && var.memory_size_mb <= 3008
    error_message = "memory_size_mb must be from 128 to 3008."
  }
}

# --- ADOT (AWS Distro for OpenTelemetry) ------------------------------------------------------
variable "adot_layer_arn" {
  description = <<-EOT
    ARN of the ADOT Lambda layer for Python, in this Region and for this architecture. Null leaves tracing off.
    Take the current ARN from the AWS documentation (AWS Distro for OpenTelemetry Lambda, Python); versions change.
    The layer adds start-up time, so measure the cold start (docs/ADOT_LAMBDA.md) before you turn it on.
  EOT
  type        = string
  default     = null
  validation {
    condition     = var.adot_layer_arn == null || can(regex("^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:layer:[A-Za-z0-9_-]+:[0-9]+$", var.adot_layer_arn))
    error_message = "adot_layer_arn must be a Lambda layer version ARN (with the version number)."
  }
}

variable "adot_sampling_ratio" {
  description = "Share of requests to trace when ADOT is on (0 to 1)."
  type        = number
  default     = 1
  validation {
    condition     = var.adot_sampling_ratio >= 0 && var.adot_sampling_ratio <= 1
    error_message = "adot_sampling_ratio must be from 0 to 1."
  }
}

variable "embedding_model_id" {
  description = "Embedding model of the memory guard. The guard code uses Titan Text Embeddings V2."
  type        = string
  default     = "amazon.titan-embed-text-v2:0"
}

variable "deletion_protection" {
  description = "Protect the table from deletion. Turn off only in a sandbox you intend to destroy (docs/TEARDOWN.md)."
  type        = bool
  default     = true
}
