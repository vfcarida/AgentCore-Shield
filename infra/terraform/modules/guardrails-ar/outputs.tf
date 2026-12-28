output "guardrail_arn" {
  description = "Guardrail ARN."
  value       = local.guardrail_arn
}

output "guardrail_version" {
  description = "Pinned Guardrail version for ApplyGuardrail and Converse."
  value       = aws_bedrock_guardrail_version.this.version
}

output "guardrail_provider" {
  description = "Provider that created the Guardrail: awscc (with Automated Reasoning) or aws."
  value       = local.use_awscc ? "awscc" : "aws"
}

output "automated_reasoning_policy_version_arn" {
  description = "Versioned Automated Reasoning policy ARN attached to the Guardrail, or null."
  value       = local.ar_version_arn
}

output "automated_reasoning_rule_ids" {
  description = "Control-library rule id => service rule id ([A-Z][0-9A-Z]{11})."
  value       = local.ar_rule_ids
}

output "guardrail_profile_id" {
  description = "Cross-Region guardrail profile of the Guardrail (with Automated Reasoning), or null. A caller of ApplyGuardrail needs the permission on this profile in every destination Region."
  value       = local.use_awscc ? lookup(local.guardrail_profile_ids, local.region, "us.guardrail.v1:0") : null
}
