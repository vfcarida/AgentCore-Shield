import type { RuntimeSpec } from "./runtime-v2.js";

// Deployment settings, read from CDK context (cdk.json "shield", or `-c shield=<json>`). The defaults are
// placeholders in the style of infra/terraform/terraform.tfvars.example: replace them before you deploy.
// Nothing here is a secret.
export interface RuntimeConfig extends RuntimeSpec {
  /** Give the runtime the OBO token exchange permissions (needs `obo`). */
  readonly useObo?: boolean;
  /** Let the runtime sign its Agent Card with the card signing key. */
  readonly signCards?: boolean;
}

export interface OboConfig {
  /** Secrets Manager secret (JSON) with the downstream OAuth client credentials. */
  readonly clientCredentialsSecretArn: string;
  readonly downstreamDiscoveryUrl: string;
  readonly credentialsMode?: "write_only" | "external";
  readonly externalClientId?: string;
  readonly grantType?: "TOKEN_EXCHANGE" | "JWT_AUTHORIZATION_GRANT";
}

export interface ShieldConfig {
  readonly namePrefix: string;
  readonly environment: string;
  readonly cognitoDomainPrefix: string;
  readonly callbackUrls: readonly string[];
  readonly logoutUrls: readonly string[];
  readonly alertEmails: readonly string[];
  readonly cognitoDeletionProtection: boolean;
  /** Service principal for aws:CalledViaAWSMCP. When empty, the optional SCP is not created. */
  readonly approvedMcpServicePrincipal: string;
  readonly orgTargetIds: readonly string[];
  readonly createAutomatedReasoningPolicy: boolean;
  /** Interceptor Lambdas. Packaging them is not part of this stack (same as the Terraform stack). */
  readonly requestInterceptorLambdaArn: string;
  readonly responseInterceptorLambdaArn: string;
  /** MCP Lambda tool targets: name to Lambda ARN and the tool schema file. Empty by default. */
  readonly mcpLambdaTargets: Readonly<Record<string, { lambdaArn: string; toolSchemaFile: string; description?: string }>>;
  /** Pinned Step Functions state machine for human approvals. Empty disables the HITL target. */
  readonly hitlStateMachineArn: string;
  readonly createHttpGateway: boolean;
  /** Create the two interceptor Lambdas here (scripts/build_lambdas.py builds the packages). When false, the two ARNs above are used. */
  readonly createLambdas: boolean;
  /** Create the human approval workflow here (hitl). It replaces hitlStateMachineArn. */
  /** Create the SLO dashboard and burn-rate alarms for the MCP Gateway (docs/SLO.md). CloudWatch dashboards and alarms are billed. */
  readonly createSlo: boolean;
  readonly sloAvailabilityTargetPct: number;
  readonly sloLatencyMs: number;
  readonly createHitl: boolean;
  /** SNS topic that notifies approvers. Empty uses the alerts topic. */
  readonly hitlApprovalTopicArn: string;
  /** Create the MCP tools Lambda and a Gateway target for each tool schema it serves. Needs createHitl. */
  readonly createMcpTools: boolean;
  /** Serve the red-team adversarial tool outputs. Only for a red-team stack. */
  readonly enableAdversarialFixtures: boolean;
  /** Create the registry publisher, its manifest bucket and the schedule. It replaces registryPublisherLambdaArn. */
  readonly createRegistryPublisher: boolean;
  /** Key ID written in the signed registry manifest. Required with createRegistryPublisher. */
  readonly registryManifestKid: string;
  /** CloudFront distribution in front of the manifest bucket. Empty means no CDN. */
  readonly registryCloudfrontDistributionId: string;
  /** Directory written by scripts/build_lambdas.py. Empty means dist/lambdas at the repository root. */
  readonly lambdaPackageDir: string;
  /** Must match the build (--arch) and the ADOT layer. */
  readonly lambdaArchitecture: "arm64" | "x86_64";
  /** ARN of the ADOT Lambda layer for Python (this Region and architecture). Empty leaves tracing off. */
  readonly adotLayerArn: string;
  readonly adotSamplingRatio: number;
  /** S3 Vectors bucket for RAG, and the roles that may write (the seeding role) and read (the agent runtime roles) vectors. */
  readonly vectorBucketName: string;
  readonly vectorWriterRoleArns: readonly string[];
  readonly vectorReaderRoleArns: readonly string[];
  /** AgentCore Runtime agents by key (supervisor, triage, ...). Empty by default. */
  readonly runtimes: Readonly<Record<string, RuntimeConfig>>;
  /** Keys of runtimes to attach to the HTTP Gateway as targets. */
  readonly httpGatewayRuntimeTargets: readonly string[];
  readonly privateVpc?: { readonly subnetIds: readonly string[]; readonly securityGroupIds: readonly string[] };
  /** On-behalf-of token exchange. Undefined disables it. */
  readonly obo?: OboConfig;
  /** Principals per registry persona (Admin, Publisher, Curator, Consumer). */
  readonly registryPersonaPrincipals: Readonly<Record<string, readonly string[]>>;
  /** ARN of the deployed registry publisher Lambda. Empty skips the schedule. */
  readonly registryPublisherLambdaArn: string;
}

const DEFAULTS: ShieldConfig = {
  namePrefix: "shield",
  environment: "dev",
  cognitoDomainPrefix: "shield-demo-auth",
  callbackUrls: ["https://playground.example.com/api/auth/callback"],
  logoutUrls: [],
  alertEmails: [],
  cognitoDeletionProtection: true,
  approvedMcpServicePrincipal: "",
  orgTargetIds: [],
  createAutomatedReasoningPolicy: true,
  requestInterceptorLambdaArn: "arn:aws:lambda:us-east-1:000000000000:function:shield-request-pipeline",
  responseInterceptorLambdaArn: "arn:aws:lambda:us-east-1:000000000000:function:shield-response-pii-scrubber",
  mcpLambdaTargets: {},
  hitlStateMachineArn: "",
  createHttpGateway: true,
  createLambdas: false,
  createSlo: true,
  sloAvailabilityTargetPct: 99.9,
  sloLatencyMs: 1000,
  createHitl: false,
  hitlApprovalTopicArn: "",
  createMcpTools: false,
  enableAdversarialFixtures: false,
  createRegistryPublisher: false,
  registryManifestKid: "",
  registryCloudfrontDistributionId: "",
  lambdaPackageDir: "",
  lambdaArchitecture: "arm64",
  adotLayerArn: "",
  adotSamplingRatio: 1,
  vectorBucketName: "shield-vectors",
  vectorWriterRoleArns: ["arn:aws:iam::000000000000:role/shield-seeder"],
  vectorReaderRoleArns: [],
  runtimes: {},
  httpGatewayRuntimeTargets: [],
  registryPersonaPrincipals: {},
  registryPublisherLambdaArn: "",
  obo: undefined,
  privateVpc: undefined,
};

export function loadConfig(raw: unknown): ShieldConfig {
  if (raw === undefined || raw === null) return DEFAULTS;
  const value = typeof raw === "string" ? (JSON.parse(raw) as unknown) : raw;
  if (typeof value !== "object" || Array.isArray(value)) throw new Error('context "shield" must be an object');
  const unknown = Object.keys(value as object).filter((k) => !(k in DEFAULTS));
  if (unknown.length > 0) throw new Error(`unknown setting(s) in context "shield": ${unknown.join(", ")}`);
  return { ...DEFAULTS, ...(value as Partial<ShieldConfig>) };
}
