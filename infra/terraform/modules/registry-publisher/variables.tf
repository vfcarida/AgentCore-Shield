variable "name_prefix" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "package_dir" {
  description = "Directory written by scripts/build_lambdas.py."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer managed key for the manifest bucket, the log group and the function environment."
  type        = string
}

variable "registry_id" {
  description = "Agent Registry ID (REGISTRY_ID)."
  type        = string
}

variable "registry_arn" {
  description = "Agent Registry ARN. The publisher gets the Consumer persona's read actions on it and nothing else."
  type        = string
}

variable "card_signing_key_arn" {
  description = "Asymmetric ECC_NIST_P256 KMS key that signs the Agent Cards (kms:Sign only; the key never leaves KMS)."
  type        = string
}

variable "manifest_kid" {
  description = "Key ID written in the signed manifest header."
  type        = string
  validation {
    condition     = length(trimspace(var.manifest_kid)) > 0
    error_message = "manifest_kid must not be empty. The publisher refuses to start without it."
  }
}

variable "manifest_prefix" {
  type    = string
  default = "manifests"
}

variable "min_records" {
  type    = number
  default = 1
}

variable "max_drop_fraction" {
  type    = number
  default = 0.5
  validation {
    condition     = var.max_drop_fraction >= 0 && var.max_drop_fraction <= 1
    error_message = "max_drop_fraction must be from 0 to 1."
  }
}

variable "cloudfront_distribution_id" {
  description = "CloudFront distribution in front of the bucket. Null means no CDN: no invalidation, no OAC bucket policy."
  type        = string
  default     = null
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
  default = 60
}

variable "memory_size_mb" {
  type    = number
  default = 512
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "adot_layer_arn" {
  type    = string
  default = null
}

variable "adot_sampling_ratio" {
  type    = number
  default = 1
}
