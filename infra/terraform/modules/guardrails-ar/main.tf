# Amazon Bedrock Guardrail (control-library/guardrails/bedrock-guardrail-config.json) and the
# Automated Reasoning policy (control-library/automated-reasoning/refund-compliance-rules.json).
#
# - hashicorp/aws 6.75 aws_bedrock_guardrail has no automated_reasoning_policy_config. When the
#   AR policy is attached (the default), the Guardrail is created with awscc_bedrock_guardrail;
#   otherwise with aws_bedrock_guardrail. Both read the same rendered JSON.
# - The Guardrail references an immutable AR policy version, as AWS recommends.
# - AR checks run in detect mode: they return findings and never block content. The caller
#   (the Supervisor) must act on the finding.
# - AR rule ids must be 12 characters matching [A-Z][0-9A-Z]{11}. The control file uses readable
#   ids, so each id is mapped to "R" + the first 11 hex characters of SHA-256(id), uppercased.
#   CDK must use the same mapping (see verify_parity.py).

data "aws_region" "current" {}
data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}

module "controls" {
  source              = "../control-renderer"
  control_library_dir = var.control_library_dir
  artifact_ids        = ["bedrock-guardrail-config", "refund-compliance-rules"]
}

locals {
  region    = data.aws_region.current.region
  guardrail = jsondecode(module.controls.files["bedrock-guardrail-config"])
  ar        = jsondecode(module.controls.files["refund-compliance-rules"])

  ar_rule_ids = { for r in local.ar.rules : r.id => "R${upper(substr(sha256(r.id), 0, 11))}" }

  content_filters = try(local.guardrail.contentPolicyConfig.filtersConfig, [])
  pii_entities    = try(local.guardrail.sensitiveInformationPolicyConfig.piiEntitiesConfig, [])
  regexes         = try(local.guardrail.sensitiveInformationPolicyConfig.regexesConfig, [])

  ar_regions = ["us-east-1", "us-west-2", "us-east-2", "eu-central-1", "eu-west-3", "eu-west-1", "ap-southeast-2"]
  # A guardrail with Automated Reasoning needs a cross-Region guardrail profile (first live apply, 2026-12).
  # The profile depends on the geography of the Region (Bedrock user guide, cross-Region guardrail inference).
  guardrail_profile_ids = {
    "us-east-1"      = "us.guardrail.v1:0", "us-east-2" = "us.guardrail.v1:0", "us-west-2" = "us.guardrail.v1:0",
    "eu-central-1"   = "eu.guardrail.v1:0", "eu-west-1" = "eu.guardrail.v1:0", "eu-west-3" = "eu.guardrail.v1:0",
    "ap-southeast-2" = "au.guardrail.v1:0",
  }
  guardrail_profile_arn = "arn:${data.aws_partition.current.partition}:bedrock:${local.region}:${data.aws_caller_identity.current.account_id}:guardrail-profile/${lookup(local.guardrail_profile_ids, local.region, "us.guardrail.v1:0")}"
}

resource "awscc_bedrock_automated_reasoning_policy" "refund" {
  count       = var.create_automated_reasoning_policy ? 1 : 0
  name        = "${var.name_prefix}-refund-compliance"
  description = local.ar.description
  kms_key_id  = var.kms_key_arn

  policy_definition = {
    version = local.ar.version
    types   = []
    variables = [
      for v in local.ar.variables : {
        name        = v.name
        type        = v.type
        description = v.description
      }
    ]
    rules = [
      for r in local.ar.rules : {
        id         = local.ar_rule_ids[r.id]
        expression = r.expression
      }
    ]
  }

  lifecycle {
    precondition {
      condition     = contains(local.ar_regions, local.region)
      error_message = "Automated Reasoning checks are available in ${join(", ", local.ar_regions)} only."
    }
    precondition {
      condition     = length(distinct(values(local.ar_rule_ids))) == length(local.ar_rule_ids)
      error_message = "Two Automated Reasoning rule ids map to the same service id."
    }
  }
}

resource "awscc_bedrock_automated_reasoning_policy_version" "refund" {
  count                        = var.create_automated_reasoning_policy ? 1 : 0
  policy_arn                   = awscc_bedrock_automated_reasoning_policy.refund[0].policy_arn
  last_updated_definition_hash = awscc_bedrock_automated_reasoning_policy.refund[0].definition_hash
}

locals {
  ar_version_arn = var.create_automated_reasoning_policy ? "${awscc_bedrock_automated_reasoning_policy.refund[0].policy_arn}:${awscc_bedrock_automated_reasoning_policy_version.refund[0].version}" : null
  use_awscc      = var.create_automated_reasoning_policy
}

# With an Automated Reasoning policy: awscc (the aws resource cannot attach it).
resource "awscc_bedrock_guardrail" "this" {
  count                     = local.use_awscc ? 1 : 0
  name                      = local.guardrail.name
  description               = local.guardrail.description
  blocked_input_messaging   = local.guardrail.blockedInputMessaging
  blocked_outputs_messaging = local.guardrail.blockedOutputsMessaging
  kms_key_arn               = var.kms_key_arn

  content_policy_config = {
    filters_config = [
      for f in local.content_filters : {
        type            = f.type
        input_strength  = f.inputStrength
        output_strength = f.outputStrength
      }
    ]
  }

  sensitive_information_policy_config = {
    pii_entities_config = [
      for p in local.pii_entities : {
        type           = p.type
        action         = p.action
        input_enabled  = try(p.inputEnabled, null)
        output_enabled = try(p.outputEnabled, null)
      }
    ]
    regexes_config = [
      for r in local.regexes : {
        name           = r.name
        description    = try(r.description, null)
        pattern        = r.pattern
        action         = r.action
        input_action   = try(r.inputAction, null)
        output_action  = try(r.outputAction, null)
        input_enabled  = try(r.inputEnabled, null)
        output_enabled = try(r.outputEnabled, null)
      }
    ]
  }

  automated_reasoning_policy_config = {
    policies             = [local.ar_version_arn]
    confidence_threshold = var.automated_reasoning_confidence_threshold
  }

  cross_region_config = {
    guardrail_profile_arn = local.guardrail_profile_arn
  }
}

# Without an Automated Reasoning policy: the aws resource.
resource "aws_bedrock_guardrail" "this" {
  count                     = local.use_awscc ? 0 : 1
  name                      = local.guardrail.name
  description               = local.guardrail.description
  blocked_input_messaging   = local.guardrail.blockedInputMessaging
  blocked_outputs_messaging = local.guardrail.blockedOutputsMessaging
  kms_key_arn               = var.kms_key_arn

  content_policy_config {
    dynamic "filters_config" {
      for_each = local.content_filters
      content {
        type            = filters_config.value.type
        input_strength  = filters_config.value.inputStrength
        output_strength = filters_config.value.outputStrength
      }
    }
  }

  sensitive_information_policy_config {
    dynamic "pii_entities_config" {
      for_each = local.pii_entities
      content {
        type           = pii_entities_config.value.type
        action         = pii_entities_config.value.action
        input_enabled  = try(pii_entities_config.value.inputEnabled, null)
        output_enabled = try(pii_entities_config.value.outputEnabled, null)
      }
    }
    dynamic "regexes_config" {
      for_each = local.regexes
      content {
        name           = regexes_config.value.name
        description    = try(regexes_config.value.description, null)
        pattern        = regexes_config.value.pattern
        action         = regexes_config.value.action
        input_action   = try(regexes_config.value.inputAction, null)
        output_action  = try(regexes_config.value.outputAction, null)
        input_enabled  = try(regexes_config.value.inputEnabled, null)
        output_enabled = try(regexes_config.value.outputEnabled, null)
      }
    }
  }

  tags = var.tags
}

locals {
  guardrail_arn = local.use_awscc ? awscc_bedrock_guardrail.this[0].guardrail_arn : aws_bedrock_guardrail.this[0].guardrail_arn
}

# A numbered, immutable Guardrail version for the agents to pin.
resource "aws_bedrock_guardrail_version" "this" {
  guardrail_arn = local.guardrail_arn
  description   = "AgentCore Shield control-library ${substr(sha256(join("", values(module.controls.files))), 0, 12)}"
  skip_destroy  = true
}
