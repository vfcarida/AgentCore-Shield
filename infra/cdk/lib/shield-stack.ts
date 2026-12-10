// AgentCore Shield on CDK. One stack, one construct per Terraform module, so the deployed result matches
// infra/terraform (steering 10-iac-parity-cdk-tf). Controls come only from control-library/.
import { resolve } from "node:path";
import { Stack, type StackProps, Tags } from "aws-cdk-lib";
import type { Construct } from "constructs";
import type { ShieldConfig } from "./config.js";
import { ControlLibrary } from "./control-renderer.js";
import { GatewayPolicy } from "./gateway-policy.js";
import { GuardrailsAr } from "./guardrails-ar.js";
import { OrgScps } from "./org-scps.js";
import { SecurityFoundation } from "./security-foundation.js";

export const CONTROL_LIBRARY_DIR = resolve(__dirname, "..", "..", "..", "control-library");

export interface ShieldStackProps extends StackProps {
  readonly config: ShieldConfig;
  /** Override for tests. */
  readonly controlLibraryDir?: string;
}

export class ShieldStack extends Stack {
  readonly controls: ControlLibrary;
  readonly securityFoundation: SecurityFoundation;
  readonly guardrailsAr: GuardrailsAr;
  readonly gatewayPolicy: GatewayPolicy;
  readonly orgScps?: OrgScps;

  constructor(scope: Construct, id: string, props: ShieldStackProps) {
    super(scope, id, props);
    const { config } = props;
    this.controls = new ControlLibrary(props.controlLibraryDir ?? CONTROL_LIBRARY_DIR);

    Tags.of(this).add("project", "agentcore-shield");
    Tags.of(this).add("environment", config.environment);
    Tags.of(this).add("managed_by", "cdk");

    this.securityFoundation = new SecurityFoundation(this, "SecurityFoundation", {
      namePrefix: config.namePrefix,
      cognitoDomainPrefix: config.cognitoDomainPrefix,
      callbackUrls: config.callbackUrls,
      logoutUrls: config.logoutUrls,
      cognitoDeletionProtection: config.cognitoDeletionProtection,
      alertEmails: config.alertEmails,
    });

    this.guardrailsAr = new GuardrailsAr(this, "GuardrailsAr", {
      namePrefix: config.namePrefix,
      controls: this.controls,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      createAutomatedReasoningPolicy: config.createAutomatedReasoningPolicy,
    });

    this.gatewayPolicy = new GatewayPolicy(this, "GatewayPolicy", {
      namePrefix: config.namePrefix,
      controls: this.controls,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      jwtDiscoveryUrl: this.securityFoundation.discoveryUrl,
      jwtAllowedClients: [this.securityFoundation.webClient.ref],
      requestInterceptorLambdaArn: config.requestInterceptorLambdaArn,
      responseInterceptorLambdaArn: config.responseInterceptorLambdaArn,
      mcpLambdaTargets: config.mcpLambdaTargets,
      hitlStateMachineArn: config.hitlStateMachineArn === "" ? undefined : config.hitlStateMachineArn,
      createHttpGateway: config.createHttpGateway,
    });

    if (config.approvedMcpServicePrincipal !== "") {
      this.orgScps = new OrgScps(this, "OrgScps", {
        namePrefix: config.namePrefix,
        controls: this.controls,
        approvedMcpServicePrincipal: config.approvedMcpServicePrincipal,
        targetIds: config.orgTargetIds,
      });
    }
  }
}
