terraform {
  # 1.11+: write-only arguments (OAuth client secrets never reach state).
  required_version = ">= 1.11.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.68.0"
    }
    # definition.policy (Guardrails/Dogwood), the Memory with namespace keys, the Guardrail with
    # Automated Reasoning, the AR policy, and the Agent Registry (hashicorp/aws#48648 and gaps).
    awscc = {
      source  = "hashicorp/awscc"
      version = ">= 1.112.0"
    }
    time = {
      source  = "hashicorp/time"
      version = ">= 0.13.0"
    }
  }
}
