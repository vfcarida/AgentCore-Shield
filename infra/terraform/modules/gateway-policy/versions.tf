terraform {
  required_version = ">= 1.11.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.68.0"
    }
    awscc = {
      source  = "hashicorp/awscc"
      version = ">= 1.112.0"
    }
  }
}
