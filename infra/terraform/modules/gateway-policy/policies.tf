# Control-library policies, one AgentCore policy per statement (the @id names the policy).
#
# - definition.cedar  (control-library/cedar/)      -> aws_bedrockagentcore_policy
# - definition.policy (guardrails/, dogwood/)       -> awscc_bedrockagentcore_policy, because
#   hashicorp/aws only models definition.cedar (hashicorp/terraform-provider-aws#48648).
#
# Policies are created after the Gateway they name. Until then the ENFORCE engine denies every
# call, so a partial apply fails closed.

module "controls" {
  source              = "../control-renderer"
  control_library_dir = var.control_library_dir
  artifact_ids        = var.policy_artifact_ids
  params = {
    gateway_arn = aws_bedrockagentcore_gateway.mcp.gateway_arn
  }
}

locals {
  artifacts = module.controls.artifacts

  policy_entries = flatten([
    for id, names in module.controls.statement_names : [
      for i, name in names : {
        key             = name
        artifact        = id
        index           = i
        api_target      = local.artifacts[id].api_target
        validation_mode = local.artifacts[id].validation_mode
        description     = "control-library/${local.artifacts[id].file} (${join(", ", local.artifacts[id].owasp)})"
      }
    ]
  ])

  cedar_policies  = { for e in local.policy_entries : e.key => e if e.api_target == "definition.cedar" }
  policy_policies = { for e in local.policy_entries : e.key => e if e.api_target == "definition.policy" }
}

resource "aws_bedrockagentcore_policy" "cedar" {
  for_each         = local.cedar_policies
  name             = each.key
  description      = each.value.description
  policy_engine_id = aws_bedrockagentcore_policy_engine.this.policy_engine_id
  validation_mode  = each.value.validation_mode

  definition {
    cedar {
      statement = module.controls.statements[each.value.artifact][each.value.index].statement
    }
  }
}

resource "awscc_bedrockagentcore_policy" "policy" {
  for_each         = local.policy_policies
  name             = each.key
  description      = each.value.description
  policy_engine_id = aws_bedrockagentcore_policy_engine.this.policy_engine_id
  validation_mode  = each.value.validation_mode
  enforcement_mode = "ACTIVE"

  definition = {
    policy = {
      statement = module.controls.statements[each.value.artifact][each.value.index].statement
    }
  }
}

check "policy_modes" {
  assert {
    condition     = alltrue([for e in local.policy_entries : e.validation_mode == "FAIL_ON_ANY_FINDINGS"])
    error_message = "Every control-library policy must use validation_mode FAIL_ON_ANY_FINDINGS (docs/PROJECT_CONTEXT.md)."
  }
  assert {
    condition     = alltrue([for e in local.policy_entries : contains(["definition.cedar", "definition.policy"], e.api_target)])
    error_message = "Policy artifacts must target definition.cedar or definition.policy."
  }
}
