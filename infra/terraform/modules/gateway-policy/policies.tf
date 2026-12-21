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

  # The actions this Gateway has. The engine refuses a statement that names any other action (first live apply), so a
  # statement for a tool without a target here (the pin-only triage-tools and memory-forensics) is not created.
  deployed_actions = toset(concat(
    flatten([for k, t in var.mcp_lambda_targets : [for d in jsondecode(file(t.tool_schema_file)) : "${k}___${d.name}"]]),
    local.hitl_enabled ? ["hitl-approval___StartExecution", "hitl-approval___DescribeExecution"] : [],
  ))
  # Read from the unrendered files: the rendered statements hold the Gateway ARN, which is unknown at plan time,
  # and for_each keys must be known. The actions do not depend on any parameter.
  statement_actions = merge([
    for id in var.policy_artifact_ids : {
      for part in slice(split("@id(\"", file("${var.control_library_dir}/${local.artifacts[id].file}")), 1, length(split("@id(\"", file("${var.control_library_dir}/${local.artifacts[id].file}")))) :
      replace(split("\"", part)[0], "-", "_") => flatten(regexall("AgentCore::Action::\"([^\"]+)\"", part))
    }
  ]...)

  policy_entries = flatten([
    for id, names in module.controls.statement_names : [
      for i, name in names : {
        key             = name
        artifact        = id
        index           = i
        api_target      = local.artifacts[id].api_target
        validation_mode = local.artifacts[id].validation_mode
        description     = "control-library/${local.artifacts[id].file} (${join(", ", local.artifacts[id].owasp)})"
      } if alltrue([for a in lookup(local.statement_actions, name, []) : contains(local.deployed_actions, a)])
    ]
  ])

  cedar_policies  = { for e in local.policy_entries : e.key => e if e.api_target == "definition.cedar" }
  policy_policies = { for e in local.policy_entries : e.key => e if e.api_target == "definition.policy" }
}

resource "aws_bedrockagentcore_policy" "cedar" {
  for_each = local.cedar_policies
  # The engine checks a new statement against the whole engine: the disburse forbids were refused as overly restrictive
  # while the only disburse permit (Dogwood) did not exist yet (first live apply).
  depends_on       = [awscc_bedrockagentcore_policy.policy]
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
    condition     = alltrue([for e in local.policy_entries : e.validation_mode == "FAIL_ON_ANY_FINDINGS" || (e.validation_mode == "IGNORE_ALL_FINDINGS" && startswith(local.artifacts[e.artifact].file, "guardrails/"))])
    error_message = "Control-library policies use FAIL_ON_ANY_FINDINGS; only guardrail statements may use IGNORE_ALL_FINDINGS, as AWS recommends (docs/PROJECT_CONTEXT.md)."
  }
  assert {
    condition     = alltrue([for e in local.policy_entries : contains(["definition.cedar", "definition.policy"], e.api_target)])
    error_message = "Policy artifacts must target definition.cedar or definition.policy."
  }
}
