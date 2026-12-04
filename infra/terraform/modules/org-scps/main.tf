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
