// AgentCore Runtime v2 agents: the Supervisor (AG-UI, JWT inbound) and the A2A specialists (A2A, SigV4 inbound),
// one execution role each, and vended log delivery. Mirrors infra/terraform/modules/runtime-v2.
//
// Every runtime pins platformVersion V2 and maxLifetime 28800. Both are optional in the service, so leaving them
// out lets the service pick values that then show up as drift after deploy.
//
// Log delivery shares ONE CloudWatch Logs resource policy for the whole stack, because an account allows few
// resource policies per Region. That is the steering's manageDeliveryResourcePolicy: false. The L1 delivery
// constructs used here do not create a policy of their own, so the setting has nothing to turn off.
import {
  Stack,
  aws_bedrockagentcore as agentcore,
  aws_iam as iam,
  aws_logs as logs,
} from "aws-cdk-lib";
import { Construct } from "constructs";

const CONTAINER_URI = /^[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com\/[a-z0-9][a-z0-9._/-]*(@sha256:[0-9a-f]{64}|:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})$/;
export const MAX_LIFETIME_SECONDS = 28800;
export const DEFAULT_HEADER_ALLOWLIST = ["Authorization", "X-Amzn-Bedrock-AgentCore-Runtime-Custom-Shield-Obo-Token"] as const;

export interface RuntimeSpec {
  readonly description?: string;
  /** ECR image pinned by digest (@sha256:...) or by a version tag; never :latest. */
  readonly containerUri: string;
  /** AGUI (Supervisor) or A2A (specialists); HTTP and MCP are also accepted. */
  readonly serverProtocol: "AGUI" | "A2A" | "HTTP" | "MCP";
  /** jwt (Cognito bearer token) or iam (SigV4, for runtimes only other runtimes call). Default iam. */
  readonly inboundAuth?: "jwt" | "iam";
  readonly idleSessionTimeoutSeconds?: number;
  readonly environmentVariables?: Readonly<Record<string, string>>;
  readonly requestHeaderAllowlist?: readonly string[];
  readonly bedrockModelArns?: readonly string[];
  /** Keys of other runtimes this one may call over A2A. */
  readonly invokes?: readonly string[];
  readonly queryVectors?: boolean;
  readonly oauth2CredentialProviderArns?: readonly string[];
  readonly oauth2SecretArns?: readonly string[];
  readonly kmsSignKeyArns?: readonly string[];
}

export interface ExtraLogSource {
  readonly arn: string;
  /** Deliver TRACES to X-Ray too (Memory and Gateway sources only; AgentCore has no TRACES delivery for runtimes). */
  readonly traces?: boolean;
}

export interface RuntimeV2Props {
  readonly namePrefix: string;
  readonly runtimes: Readonly<Record<string, RuntimeSpec>>;
  readonly kmsKeyArn: string;
  readonly jwtDiscoveryUrl: string;
  readonly jwtAllowedClients: readonly string[];
  readonly privateVpc?: { readonly subnetIds: readonly string[]; readonly securityGroupIds: readonly string[] };
  readonly ssmParameterPrefix?: string;
  readonly guardrailArn?: string;
  readonly vectorIndexArn?: string;
  readonly extraLogSources?: Readonly<Record<string, ExtraLogSource>>;
  readonly logRetentionDays?: number;
  /** Create the single CloudWatch Logs resource policy for vended log delivery. Default true. */
  readonly createSharedDeliveryPolicy?: boolean;
}

export class RuntimeV2 extends Construct {
  readonly runtimes: ReadonlyMap<string, agentcore.CfnRuntime>;
  readonly roles: ReadonlyMap<string, iam.CfnRole>;
  readonly runtimeNames: Readonly<Record<string, string>>;

  constructor(scope: Construct, id: string, props: RuntimeV2Props) {
    super(scope, id);
    const stack = Stack.of(this);
    const { account, region, partition } = stack;
    const prefix = props.namePrefix;
    const specs = props.runtimes;
    const ssmPrefix = props.ssmParameterPrefix ?? "/agentcore-shield";

    // ---- input checks (the Terraform variable validations) -------------------------------------------
    if (props.jwtAllowedClients.length === 0) throw new Error("At least one allowed client is required.");
    if (!ssmPrefix.startsWith("/") || ssmPrefix.endsWith("/")) throw new Error("ssmParameterPrefix must start with / and must not end with /.");
    if (props.privateVpc && (props.privateVpc.subnetIds.length === 0 || props.privateVpc.securityGroupIds.length === 0)) {
      throw new Error("privateVpc needs at least one subnet and one security group.");
    }
    for (const [key, r] of Object.entries(specs)) {
      if (!CONTAINER_URI.test(r.containerUri) || r.containerUri.endsWith(":latest")) {
        throw new Error("containerUri must be an ECR image pinned by @sha256 digest or a version tag. :latest is not allowed.");
      }
      if (!["AGUI", "A2A", "HTTP", "MCP"].includes(r.serverProtocol)) throw new Error("serverProtocol must be AGUI, A2A, HTTP, or MCP.");
      const idle = r.idleSessionTimeoutSeconds ?? 900;
      if (idle < 60 || idle > MAX_LIFETIME_SECONDS) throw new Error("idleSessionTimeoutSeconds must be from 60 to 28800 (at most maxLifetime).");
      const env = Object.entries(r.environmentVariables ?? {});
      if (env.length > 50 || env.reduce((n, [k, v]) => n + k.length + v.length, 0) > 4096) {
        throw new Error("Each runtime may have at most 50 environment variables and 4096 characters in total. Put larger configuration in SSM.");
      }
      for (const peer of r.invokes ?? []) {
        if (!(peer in specs) || peer === key) throw new Error("invokes must name other runtimes of this stack.");
      }
      if ((r.bedrockModelArns ?? []).some((a) => a.includes("*"))) throw new Error("bedrockModelArns must name models or inference profiles exactly, without wildcards.");
    }

    const names = Object.fromEntries(Object.keys(specs).map((k) => [k, `${prefix}_${k}`.replaceAll("-", "_")]));
    this.runtimeNames = names;

    // ---- execution roles -----------------------------------------------------------------------------
    // One role per runtime, narrowed from the AgentCore Runtime execution role reference: user-id tokens are denied,
    // model access is limited to the listed ARNs, and no Memory data-plane action is granted (agents reach Memory
    // only through the Gateway).
    const trust = {
      Version: "2012-10-17",
      Statement: [{
        Effect: "Allow", Principal: { Service: "bedrock-agentcore.amazonaws.com" }, Action: "sts:AssumeRole",
        Condition: { StringEquals: { "aws:SourceAccount": account }, ArnLike: { "aws:SourceArn": `arn:${partition}:bedrock-agentcore:${region}:${account}:*` } },
      }],
    };
    const roles = new Map<string, iam.CfnRole>();
    const identity = `arn:${partition}:bedrock-agentcore:${region}:${account}:workload-identity-directory/default`;
    for (const [key, r] of Object.entries(specs)) {
      const ecr = /^([0-9]{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com\/([^@:]+)/.exec(r.containerUri) as RegExpExecArray;
      const repoArn = `arn:${partition}:ecr:${ecr[2]}:${ecr[1]}:repository/${ecr[3]}`;
      const logGroups = `arn:${partition}:logs:${region}:${account}:log-group:/aws/bedrock-agentcore/runtimes/*`;
      const s: object[] = [
        { Sid: "PullImage", Effect: "Allow", Action: ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], Resource: repoArn },
        // ECR, X-Ray, and CloudWatch metrics do not support resource-level permissions for these actions.
        // See docs/adr/0001-wildcard-resources.md.
        { Sid: "EcrAuthorization", Effect: "Allow", Action: "ecr:GetAuthorizationToken", Resource: "*" },
        { Sid: "XRay", Effect: "Allow", Action: ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules", "xray:GetSamplingTargets"], Resource: "*" },
        { Sid: "Metrics", Effect: "Allow", Action: "cloudwatch:PutMetricData", Resource: "*", Condition: { StringEquals: { "cloudwatch:namespace": "bedrock-agentcore" } } },
        { Sid: "RuntimeLogGroups", Effect: "Allow", Action: ["logs:CreateLogGroup", "logs:DescribeLogStreams"], Resource: logGroups },
        { Sid: "RuntimeLogStreams", Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: `${logGroups}:log-stream:*` },
        { Sid: "DescribeLogGroups", Effect: "Allow", Action: "logs:DescribeLogGroups", Resource: `arn:${partition}:logs:${region}:${account}:log-group:*` },
        { Sid: "WorkloadAccessToken", Effect: "Allow", Action: ["bedrock-agentcore:GetWorkloadAccessToken", "bedrock-agentcore:GetWorkloadAccessTokenForJWT"], Resource: [identity, `${identity}/workload-identity/${names[key]}-*`] },
        { Sid: "NoUserIdTokens", Effect: "Deny", Action: "bedrock-agentcore:GetWorkloadAccessTokenForUserId", Resource: "*" },
        // SSM warm-up: large configuration lives in SSM because of the V2 environment size limit.
        { Sid: "ReadConfig", Effect: "Allow", Action: ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"], Resource: [`arn:${partition}:ssm:${region}:${account}:parameter${ssmPrefix}/${key}`, `arn:${partition}:ssm:${region}:${account}:parameter${ssmPrefix}/${key}/*`] },
        { Sid: "DecryptConfigAndData", Effect: "Allow", Action: "kms:Decrypt", Resource: props.kmsKeyArn, Condition: { StringEquals: { "kms:ViaService": [`ssm.${region}.amazonaws.com`, `s3vectors.${region}.amazonaws.com`] } } },
      ];
      if ((r.bedrockModelArns ?? []).length > 0) s.push({ Sid: "InvokeModels", Effect: "Allow", Action: ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"], Resource: [...(r.bedrockModelArns ?? [])] });
      if (props.guardrailArn !== undefined) s.push({ Sid: "ApplyGuardrail", Effect: "Allow", Action: "bedrock:ApplyGuardrail", Resource: props.guardrailArn });
      if (r.queryVectors && props.vectorIndexArn !== undefined) s.push({ Sid: "QueryVectors", Effect: "Allow", Action: ["s3vectors:QueryVectors", "s3vectors:GetVectors"], Resource: props.vectorIndexArn });
      // OBO token exchange (spec 01): the token vault and the credential providers this agent uses.
      if ((r.oauth2CredentialProviderArns ?? []).length > 0) {
        s.push({
          Sid: "OboTokenExchange", Effect: "Allow", Action: "bedrock-agentcore:GetResourceOauth2Token",
          Resource: [`arn:${partition}:bedrock-agentcore:${region}:${account}:token-vault/default`, ...(r.oauth2CredentialProviderArns ?? []), identity, `${identity}/workload-identity/${names[key]}-*`],
        });
      }
      if ((r.oauth2SecretArns ?? []).length > 0) s.push({ Sid: "OboProviderSecret", Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: [...(r.oauth2SecretArns ?? [])] });
      if ((r.kmsSignKeyArns ?? []).length > 0) s.push({ Sid: "SignAgentCards", Effect: "Allow", Action: ["kms:Sign", "kms:GetPublicKey"], Resource: [...(r.kmsSignKeyArns ?? [])] });
      roles.set(key, new iam.CfnRole(this, `Role-${key}`, {
        roleName: `${prefix}-rt-${key}`,
        assumeRolePolicyDocument: trust,
        policies: [{ policyName: "runtime-base", policyDocument: { Version: "2012-10-17", Statement: s } }],
      }));
    }
    this.roles = roles;

    // ---- runtimes ------------------------------------------------------------------------------------
    const runtimes = new Map<string, agentcore.CfnRuntime>();
    for (const [key, r] of Object.entries(specs)) {
      runtimes.set(key, new agentcore.CfnRuntime(this, `Runtime-${key}`, {
        agentRuntimeName: names[key] as string,
        description: r.description,
        roleArn: (roles.get(key) as iam.CfnRole).attrArn,
        platformVersion: "V2",
        lifecycleConfiguration: { idleRuntimeSessionTimeout: r.idleSessionTimeoutSeconds ?? 900, maxLifetime: MAX_LIFETIME_SECONDS },
        agentRuntimeArtifact: { containerConfiguration: { containerUri: r.containerUri } },
        networkConfiguration: props.privateVpc
          ? { networkMode: "VPC", networkModeConfig: { subnets: [...props.privateVpc.subnetIds], securityGroups: [...props.privateVpc.securityGroupIds] } }
          : { networkMode: "PUBLIC" },
        protocolConfiguration: r.serverProtocol,
        // JWT inbound for user-facing runtimes; no authorizer means SigV4 (IAM) inbound, used by the A2A specialists
        // that only the Supervisor calls.
        ...((r.inboundAuth ?? "iam") === "jwt"
          ? { authorizerConfiguration: { customJwtAuthorizer: { discoveryUrl: props.jwtDiscoveryUrl, allowedClients: [...props.jwtAllowedClients] } } }
          : {}),
        // Authorization is accepted in the allowlist only for a JWT runtime (first live apply); mirrors runtime-v2/main.tf.
        requestHeaderConfiguration: { requestHeaderAllowlist: [...(r.requestHeaderAllowlist ?? DEFAULT_HEADER_ALLOWLIST)].filter((h) => (r.inboundAuth ?? "iam") === "jwt" || h.toLowerCase() !== "authorization") },
        // SHIELD_SSM_PREFIX is the bootstrap variable the agents read (runtime_support.BOOTSTRAP_ENV_VARS); it is set
        // here so it always matches the ReadConfig scope of the execution role.
        environmentVariables: { ...(r.environmentVariables ?? {}), SHIELD_SSM_PREFIX: `${ssmPrefix}/${key}` },
      }));
    }
    this.runtimes = runtimes;

    // A2A calls between runtimes (Supervisor to specialists, SigV4). A separate policy resource, because the
    // peers' ARNs only exist after the runtimes do; a runtime may only call the runtimes it names in `invokes`.
    for (const [key, r] of Object.entries(specs)) {
      if ((r.invokes ?? []).length === 0) continue;
      new iam.CfnRolePolicy(this, `Peers-${key}`, {
        roleName: (roles.get(key) as iam.CfnRole).ref,
        policyName: "runtime-peers",
        policyDocument: {
          Version: "2012-10-17",
          Statement: [{
            Sid: "InvokePeers", Effect: "Allow", Action: "bedrock-agentcore:InvokeAgentRuntime",
            Resource: (r.invokes ?? []).flatMap((peer) => {
              const arn = (runtimes.get(peer) as agentcore.CfnRuntime).attrAgentRuntimeArn;
              return [arn, `${arn}/runtime-endpoint/*`];
            }),
          }],
        },
      });
    }

    // ---- vended log delivery -------------------------------------------------------------------------
    // Log types: APPLICATION_LOGS for every source; TRACES only for Memory and Gateway sources (AgentCore does not
    // offer TRACES delivery for runtimes; runtime spans come from ADOT).
    const extra = props.extraLogSources ?? {};
    const vendedPrefix = `/aws/vendedlogs/bedrock-agentcore/${prefix}`;
    const retention = props.logRetentionDays ?? 30;
    const sources: Array<{ key: string; arn: string; traces: boolean }> = [
      ...[...runtimes.entries()].map(([k, rt]) => ({ key: `runtime-${k}`, arn: rt.attrAgentRuntimeArn, traces: false })),
      ...Object.entries(extra).map(([k, s]) => ({ key: k, arn: s.arn, traces: s.traces ?? false })),
    ];
    let sharedPolicy: logs.CfnResourcePolicy | undefined;
    if (props.createSharedDeliveryPolicy ?? true) {
      sharedPolicy = new logs.CfnResourcePolicy(this, "DeliveryPolicy", {
        policyName: `${prefix}-vended-log-delivery`,
        policyDocument: stack.toJsonString({
          Version: "2012-10-17",
          Statement: [{
            Sid: "AWSLogDeliveryWrite", Effect: "Allow", Principal: { Service: "delivery.logs.amazonaws.com" },
            Action: ["logs:CreateLogStream", "logs:PutLogEvents"],
            Resource: `arn:${partition}:logs:${region}:${account}:log-group:${vendedPrefix}/*:log-stream:*`,
            Condition: { StringEquals: { "aws:SourceAccount": account }, ArnLike: { "aws:SourceArn": `arn:${partition}:logs:${region}:${account}:*` } },
          }],
        }),
      });
    }
    const traceSources = sources.filter((s) => s.traces);
    const xray = traceSources.length > 0 ? new logs.CfnDeliveryDestination(this, "XrayDestination", { name: `${prefix}-xray`, deliveryDestinationType: "XRAY" }) : undefined;
    for (const s of sources) {
      const group = new logs.CfnLogGroup(this, `LogGroup-${s.key}`, { logGroupName: `${vendedPrefix}/${s.key}`, retentionInDays: retention, kmsKeyId: props.kmsKeyArn });
      const source = new logs.CfnDeliverySource(this, `LogSource-${s.key}`, { name: `${prefix}-${s.key}-logs`, logType: "APPLICATION_LOGS", resourceArn: s.arn });
      const destination = new logs.CfnDeliveryDestination(this, `LogDestination-${s.key}`, {
        name: `${prefix}-${s.key}-cwl`, deliveryDestinationType: "CWL", destinationResourceArn: group.attrArn,
      });
      const delivery = new logs.CfnDelivery(this, `LogDelivery-${s.key}`, { deliverySourceName: source.name, deliveryDestinationArn: destination.attrArn });
      delivery.addResourceDependency(source);
      if (sharedPolicy) delivery.addResourceDependency(sharedPolicy);
      if (s.traces && xray) {
        const traceSource = new logs.CfnDeliverySource(this, `TraceSource-${s.key}`, { name: `${prefix}-${s.key}-traces`, logType: "TRACES", resourceArn: s.arn });
        const traceDelivery = new logs.CfnDelivery(this, `TraceDelivery-${s.key}`, { deliverySourceName: traceSource.name, deliveryDestinationArn: xray.attrArn });
        traceDelivery.addResourceDependency(traceSource);
      }
    }
  }
}
