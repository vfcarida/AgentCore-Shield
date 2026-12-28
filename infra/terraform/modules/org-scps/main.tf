# Optional service control policy (control-library/iam-scp/org-mcp-governance-scp.json): deny
# any request made through an AWS MCP service other than the approved one (aws:CalledViaAWSMCP).
# Apply from the Organizations management account (or a delegated administrator) with a
# provider that has organizations:* rights there. Test on a sandbox OU before wider targets.

module "controls" {
  source              = "../control-renderer"
  control_library_dir = var.control_library_dir
  artifact_ids        = ["org-mcp-governance-scp"]
  params = {
    approved_mcp_service_principal = var.approved_mcp_service_principal
  }
}

resource "aws_organizations_policy" "mcp_governance" {
  name        = "${var.name_prefix}-mcp-governance"
  description = "Deny requests through AWS MCP services other than ${var.approved_mcp_service_principal} (ASI04, MCP09:2025)."
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(jsondecode(module.controls.files["org-mcp-governance-scp"]))
  tags        = var.tags
}

resource "aws_organizations_policy_attachment" "mcp_governance" {
  for_each  = toset(var.target_ids)
  policy_id = aws_organizations_policy.mcp_governance.id
  target_id = each.value
}

# Optional second SCP (control-library/iam-scp/policy-mode-guard-scp.json): only the admin principal may change a
# Gateway or its policy engine. UpdateGateway can switch the engine from ENFORCE to LOG_ONLY or detach it, and no
# condition key protects that field, so the action itself is denied to everyone else (docs/RUNBOOK.md).
module "mode_guard_controls" {
  count               = var.policy_admin_principal_arn == null ? 0 : 1
  source              = "../control-renderer"
  control_library_dir = var.control_library_dir
  artifact_ids        = ["policy-mode-guard-scp"]
  params = {
    policy_admin_principal_arn = var.policy_admin_principal_arn
  }
}

resource "aws_organizations_policy" "policy_mode_guard" {
  count       = var.policy_admin_principal_arn == null ? 0 : 1
  name        = "${var.name_prefix}-policy-mode-guard"
  description = "Only ${var.policy_admin_principal_arn} may update or delete AgentCore Gateways, policies and policy engines (ASI03)."
  type        = "SERVICE_CONTROL_POLICY"
  content     = jsonencode(jsondecode(module.mode_guard_controls[0].files["policy-mode-guard-scp"]))
  tags        = var.tags
}

resource "aws_organizations_policy_attachment" "policy_mode_guard" {
  for_each  = var.policy_admin_principal_arn == null ? toset([]) : toset(var.target_ids)
  policy_id = aws_organizations_policy.policy_mode_guard[0].id
  target_id = each.value
}
