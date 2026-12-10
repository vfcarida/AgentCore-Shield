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

export interface OrgScpsProps {
  readonly namePrefix: string;
  readonly controls: ControlLibrary;
  /** Service principal of aws:CalledViaAWSMCP that the organization approves, for example aws-mcp.amazonaws.com. */
  readonly approvedMcpServicePrincipal: string;
  /** Root, OU or account ids to attach the policy to. */
  readonly targetIds?: readonly string[];
}

export class OrgScps extends Construct {
  readonly policy: organizations.CfnPolicy;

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
  }
}
