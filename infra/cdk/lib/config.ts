// Deployment settings, read from CDK context (cdk.json "shield", or `-c shield=<json>`). The defaults are
// placeholders in the style of infra/terraform/terraform.tfvars.example: replace them before you deploy.
// Nothing here is a secret.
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
  /** S3 Vectors bucket for RAG, and the roles that may write (the seeding role) and read (the agent runtime roles) vectors. */
  readonly vectorBucketName: string;
  readonly vectorWriterRoleArns: readonly string[];
  readonly vectorReaderRoleArns: readonly string[];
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
  vectorBucketName: "shield-vectors",
  vectorWriterRoleArns: ["arn:aws:iam::000000000000:role/shield-seeder"],
  vectorReaderRoleArns: [],
};

export function loadConfig(raw: unknown): ShieldConfig {
  if (raw === undefined || raw === null) return DEFAULTS;
  const value = typeof raw === "string" ? (JSON.parse(raw) as unknown) : raw;
  if (typeof value !== "object" || Array.isArray(value)) throw new Error('context "shield" must be an object');
  const unknown = Object.keys(value as object).filter((k) => !(k in DEFAULTS));
  if (unknown.length > 0) throw new Error(`unknown setting(s) in context "shield": ${unknown.join(", ")}`);
  return { ...DEFAULTS, ...(value as Partial<ShieldConfig>) };
}
