// Optional service control policy (control-library/iam-scp/org-mcp-governance-scp.json): deny any request
// made through an AWS MCP service other than the approved one (aws:CalledViaAWSMCP). Mirrors
// infra/terraform/modules/org-scps.
//
// Deploy from the Organizations management account (or a delegated administrator). Test on a sandbox OU
// before wider targets.
import { aws_organizations as organizations } from "aws-cdk-lib";
import { Construct } from "constructs";
import type { ControlLibrary } from "./control-renderer.js";

const PRINCIPAL = /^[a-z0-9-]+(\.[a-z0-9-]+)*\.amazonaws\.com$/;
const TARGET = /^(r-[0-9a-z]{4,32}|ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}|[0-9]{12})$/;
const ADMIN = /^arn:aws[a-z-]*:iam::([0-9]{12}|\*):(role|user)\/[A-Za-z0-9+=,.@_/*-]+$/;

export interface OrgScpsProps {
  readonly namePrefix: string;
  readonly controls: ControlLibrary;
  /** Service principal of aws:CalledViaAWSMCP that the organization approves, for example aws-mcp.amazonaws.com. */
  readonly approvedMcpServicePrincipal: string;
  /** Root, OU or account ids to attach the policy to. */
  readonly targetIds?: readonly string[];
  /** Creates the policy-mode guard SCP (control-library/iam-scp/policy-mode-guard-scp.json) when set: only this principal
   * (ARN or ArnLike pattern) may update or delete Gateways, policies and policy engines. Use the CloudFormation execution role. */
  readonly policyAdminPrincipalArn?: string;
}

export class OrgScps extends Construct {
  readonly policy: organizations.CfnPolicy;
  readonly policyModeGuard?: organizations.CfnPolicy;

  constructor(scope: Construct, id: string, props: OrgScpsProps) {
    super(scope, id);
    if (!PRINCIPAL.test(props.approvedMcpServicePrincipal)) {
      throw new Error("approvedMcpServicePrincipal must be a service principal such as aws-mcp.amazonaws.com.");
    }
    const targets = props.targetIds ?? [];
    for (const t of targets) {
      if (!TARGET.test(t)) throw new Error("targetIds must be a root, OU or account id.");
    }
    const rendered = props.controls.render("org-mcp-governance-scp", { approved_mcp_service_principal: props.approvedMcpServicePrincipal });
    this.policy = new organizations.CfnPolicy(this, "McpGovernance", {
      name: `${props.namePrefix}-mcp-governance`,
      description: `Deny requests through AWS MCP services other than ${props.approvedMcpServicePrincipal} (ASI04, MCP09:2025).`,
      type: "SERVICE_CONTROL_POLICY",
      content: JSON.parse(rendered.text) as object,
      targetIds: targets.length > 0 ? [...targets] : undefined,
    });
    // UpdateGateway can switch the engine from ENFORCE to LOG_ONLY or detach it, and no condition key protects that
    // field, so the action is denied to everyone but the admin principal (docs/RUNBOOK.md, Policy-mode change).
    if (props.policyAdminPrincipalArn !== undefined && props.policyAdminPrincipalArn !== "") {
      if (!ADMIN.test(props.policyAdminPrincipalArn)) throw new Error("policyAdminPrincipalArn must be an IAM role or user ARN (the account may be *).");
      const guard = props.controls.render("policy-mode-guard-scp", { policy_admin_principal_arn: props.policyAdminPrincipalArn });
      this.policyModeGuard = new organizations.CfnPolicy(this, "PolicyModeGuard", {
        name: `${props.namePrefix}-policy-mode-guard`,
        description: `Only ${props.policyAdminPrincipalArn} may update or delete AgentCore Gateways, policies and policy engines (ASI03).`,
        type: "SERVICE_CONTROL_POLICY",
        content: JSON.parse(guard.text) as object,
        targetIds: targets.length > 0 ? [...targets] : undefined,
      });
    }
  }
}
