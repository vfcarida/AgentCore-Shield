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
  /** Deletion protection on the user pool and the approvals, baseline and erasure-audit tables; RETAIN on the tool-schema
   * bucket and the Lambda log groups. false only in a sandbox you intend to delete (sandbox.context.example.json). */
  readonly deletionProtection: boolean;
  /** Alert the alerts topic when a Gateway, policy or policy engine is changed (EventBridge on CloudTrail). Needs a CloudTrail trail that logs management events: createAuditTrail, or one the account already has. */
  readonly alertOnPolicyChanges: boolean;
  /** With approvedMcpServicePrincipal, also create the policy-mode guard SCP for this principal. Empty creates none. */
  readonly policyAdminPrincipalArn: string;
  /** Days a deleted KMS key of this stack waits before it is deleted, 7 to 30. */
  readonly kmsDeletionWindowDays: number;
  /** Service principal for aws:CalledViaAWSMCP. When empty, the optional SCP is not created. */
  readonly approvedMcpServicePrincipal: string;
  readonly orgTargetIds: readonly string[];
  readonly createAutomatedReasoningPolicy: boolean;
  /** ARNs of interceptor Lambdas you deployed yourself. Ignored when createLambdas is true (the stack creates them). */
  readonly requestInterceptorLambdaArn: string;
  readonly responseInterceptorLambdaArn: string;
  /** Extra MCP Lambda tool targets for functions you deployed yourself: name to Lambda ARN and the tool schema file. With createMcpTools the stack adds the targets of its own tools Lambda and these are merged in. */
  readonly mcpLambdaTargets: Readonly<Record<string, { lambdaArn: string; toolSchemaFile: string; description?: string }>>;
  /** Pinned ARN of a state machine you deployed yourself. Empty disables the HITL target. Ignored when createHitl is true. */
  readonly hitlStateMachineArn: string;
  readonly createHttpGateway: boolean;
  /** Create the two interceptor Lambdas here (scripts/build_lambdas.py builds the packages). When false, the two ARNs above are used. */
  readonly createLambdas: boolean;
  /** Create the human approval workflow here (hitl). It replaces hitlStateMachineArn. */
  /** Create the SLO dashboard and burn-rate alarms for the MCP Gateway (docs/SLO.md). CloudWatch dashboards and alarms are billed. */
  readonly createSlo: boolean;
  /** Also issue the three scopes that the demo tools check (finding F2). Off by default. */
  readonly enableDemoScopes: boolean;
  readonly sloAvailabilityTargetPct: number;
  readonly sloLatencyMs: number;
  /** Show the AgentCore Runtime, Memory and Policy widgets on the SLO dashboard. */
  readonly sloIncludeAgentcoreLayers: boolean;
  /** Alarm when the Gateway has no requests, or its metrics do not arrive with the Resource dimension. Off by default. */
  readonly sloAlarmOnNoTraffic: boolean;
  readonly sloNoTrafficMinutes: number;
  readonly createHitl: boolean;
  /** SNS topic that notifies approvers, if you already have one. Empty creates a topic of its own for the approvals. */
  readonly hitlApprovalTopicArn: string;
  /** E-mail addresses told about approval requests (the topic that createHitl creates). Whoever may decide is set by the Cognito group. */
  readonly approverEmails: readonly string[];
  /** Create the MCP tools Lambda and a Gateway target for each tool schema it serves. Needs createHitl. */
  readonly createMcpTools: boolean;
  /** Days that CloudWatch Logs keeps the logs of the Lambda functions this stack creates. CloudWatch Logs cannot make logs immutable: see docs/AUDIT_LOGGING.md. */
  readonly logRetentionDays: number;
  /** Create the audit trail: a CloudTrail trail for the Bedrock and AgentCore calls, delivered to an S3 bucket with Object Lock and its own KMS key. Data events are billed per event. */
  readonly createAuditTrail: boolean;
  /** Days that Object Lock keeps each audit log file. */
  readonly auditRetentionDays: number;
  /** GOVERNANCE (a named principal can bypass) or COMPLIANCE (nobody can, and it cannot be undone). */
  readonly auditObjectLockMode: "GOVERNANCE" | "COMPLIANCE";
  /** IAM principals that may bypass GOVERNANCE retention on the audit bucket. Empty means nobody. */
  readonly auditBypassPrincipalArns: readonly string[];
  /** CloudTrail data event resource types to record. Undefined uses the default (Gateway, Memory, Runtime, policy engine, guardrails, model calls). An empty list records no data events. */
  readonly auditDataEventResourceTypes?: readonly string[];
  /** ON (default) makes every user of the Cognito pool set up a TOTP authenticator at the first sign-in. OPTIONAL lets users choose. Cognito sets this for the whole pool, not per group. */
  readonly cognitoMfaConfiguration: "ON" | "OPTIONAL";
  /** Create the Gateway canary (CloudWatch Synthetics): one anonymous request to the MCP Gateway every few minutes, an alarm and a dashboard. */
  readonly createCanary: boolean;
  readonly canaryScheduleMinutes: number;
  /** A run fails when the Gateway takes longer than this to answer. */
  readonly canaryLatencyMs: number;
  readonly canarySuccessThresholdPct: number;
  /** Create the GDPR Article 17 erasure Lambda and its audit table. Invoked with IAM only. Needs createLambdas. */
  readonly createGdprErasure: boolean;
  /** anonymize replaces the person's identifier in approval records with a one-way marker and keeps the records. keep leaves them. */
  readonly erasureApprovalsMode: "anonymize" | "keep";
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
  /** ARN of a registry publisher Lambda you deployed yourself. Empty skips the schedule. Ignored when createRegistryPublisher is true. */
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
  deletionProtection: true,
  alertOnPolicyChanges: true,
  policyAdminPrincipalArn: "",
  kmsDeletionWindowDays: 30,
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
  enableDemoScopes: false,
  sloAvailabilityTargetPct: 99.9,
  sloLatencyMs: 1000,
  sloIncludeAgentcoreLayers: true,
  sloAlarmOnNoTraffic: false,
  sloNoTrafficMinutes: 60,
  createHitl: false,
  hitlApprovalTopicArn: "",
  approverEmails: [],
  createMcpTools: false,
  logRetentionDays: 30,
  createAuditTrail: false,
  auditRetentionDays: 90,
  auditObjectLockMode: "GOVERNANCE",
  auditBypassPrincipalArns: [],
  auditDataEventResourceTypes: undefined,
  cognitoMfaConfiguration: "ON",
  createCanary: false,
  canaryScheduleMinutes: 5,
  canaryLatencyMs: 2000,
  canarySuccessThresholdPct: 90,
  createGdprErasure: false,
  erasureApprovalsMode: "anonymize",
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
