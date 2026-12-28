// The policy engine, the Gateways, their roles, the tool targets and the control-library policies. Mirrors
// infra/terraform/modules/gateway-policy.
//
// - Gateways are segregated by protocol: the MCP Gateway carries MCP Lambda tools and the Step Functions
//   connector; the HTTP Gateway carries AgentCore Runtime targets. The service refuses HTTP targets on an MCP Gateway.
// - Both Gateways use the same policy engine in ENFORCE mode. A Gateway that the policies do not name is
//   denied by default (fail closed). Policies are created after the Gateway they name.
// - Policy artifacts become one AgentCore policy per statement; the @id names the policy.
import { readFileSync } from "node:fs";
import { Aws, Fn, RemovalPolicy, Stack, Token, aws_bedrockagentcore as agentcore, aws_iam as iam, aws_kms as kms, aws_s3 as s3, aws_s3_deployment as s3deploy } from "aws-cdk-lib";
import { Construct } from "constructs";
import { type ControlLibrary, type Statement, assertUniqueNames } from "./control-renderer.js";

const LAMBDA_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+(:[A-Za-z0-9_$-]+)?$/;
const STATE_MACHINE_ARN = /^arn:aws[a-z-]*:states:[a-z0-9-]+:[0-9]{12}:stateMachine:[A-Za-z0-9_-]+$/;
const RUNTIME_ARN = /^arn:aws[a-z-]*:bedrock-agentcore:[a-z0-9-]+:[0-9]{12}:runtime\/[A-Za-z0-9_-]+$/;
const TARGET_NAME = /^([0-9a-zA-Z][-]?){1,100}$/;

export interface McpLambdaTarget {
  readonly lambdaArn: string;
  /** Path of the tool schema JSON uploaded to the schema bucket. */
  readonly toolSchemaFile: string;
  readonly description?: string;
}

export interface RuntimeTarget {
  readonly runtimeArn: string;
  readonly qualifier?: string;
  readonly description?: string;
}

export interface GatewayPolicyProps {
  readonly namePrefix: string;
  /** Delete the tool-schema bucket with its objects and versions when the stack is deleted. Only for a sandbox. */
  readonly forceDestroy?: boolean;
  readonly controls: ControlLibrary;
  readonly policyArtifactIds?: readonly string[];
  readonly kmsKeyArn: string;
  readonly jwtDiscoveryUrl: string;
  readonly jwtAllowedClients: readonly string[];
  readonly mcpSupportedVersions?: readonly string[];
  readonly sessionTimeoutSeconds?: number;
  readonly requestInterceptorLambdaArn: string;
  readonly responseInterceptorLambdaArn: string;
  readonly mcpLambdaTargets?: Readonly<Record<string, McpLambdaTarget>>;
  readonly hitlStateMachineArn?: string;
  readonly createHttpGateway?: boolean;
  readonly runtimeTargets?: Readonly<Record<string, RuntimeTarget>>;
  readonly memoryArn?: string;
}

/** The one statement validated with IGNORE_ALL_FINDINGS: a guardrail forbid for one action (AWS reports it as overly restrictive under
 * FAIL_ON_ANY_FINDINGS). A new guardrail statement must be added here on purpose. Mirrors ignore_findings_statements in policies.tf. */
export const IGNORE_FINDINGS_STATEMENTS: readonly string[] = ["mcp_input_forbid_prompt_injection"];
export const DEFAULT_POLICY_ARTIFACTS = ["refund-abac", "tenant-and-scope-isolation", "mcp-io-guardrails", "disburse-only-approved"] as const;

export class GatewayPolicy extends Construct {
  readonly policyEngine: agentcore.CfnPolicyEngine;
  readonly mcpGateway: agentcore.CfnGateway;
  readonly httpGateway?: agentcore.CfnGateway;
  readonly mcpGatewayRole: iam.CfnRole;
  readonly httpGatewayRole?: iam.CfnRole;
  readonly toolSchemaBucket: s3.Bucket;
  /** Policy name (the @id with underscores) to the policy resource. */
  readonly policies: ReadonlyMap<string, agentcore.CfnPolicy>;
  readonly statementNames: readonly string[];

  constructor(scope: Construct, id: string, props: GatewayPolicyProps) {
    super(scope, id);
    const stack = Stack.of(this);
    const { account, region, partition } = stack;
    const prefix = props.namePrefix;
    const sessionTimeout = props.sessionTimeoutSeconds ?? 28800;
    const targets = props.mcpLambdaTargets ?? {};
    const runtimeTargets = props.runtimeTargets ?? {};
    const createHttp = props.createHttpGateway ?? true;

    // ---- input checks (the Terraform variable validations) -------------------------------------------
    if (!props.jwtDiscoveryUrl.startsWith("https://") || !props.jwtDiscoveryUrl.endsWith("/.well-known/openid-configuration")) {
      throw new Error("jwtDiscoveryUrl must be an https URL ending in /.well-known/openid-configuration.");
    }
    if (props.jwtAllowedClients.length === 0) {
      throw new Error("At least one allowed client is required; an empty list would accept any client of the pool.");
    }
    if (sessionTimeout < 900 || sessionTimeout > 28800) throw new Error("sessionTimeoutSeconds must be from 900 to 28800.");
    for (const [k, v] of [["requestInterceptorLambdaArn", props.requestInterceptorLambdaArn], ["responseInterceptorLambdaArn", props.responseInterceptorLambdaArn]] as const) {
      if (!Token.isUnresolved(v) && !LAMBDA_ARN.test(v)) throw new Error(`${k} must be a Lambda function ARN.`);
    }
    for (const [name, t] of Object.entries(targets)) {
      if (!TARGET_NAME.test(name) || name.includes("___")) throw new Error("Target names must match the Gateway pattern and must not contain ___ (the tool name separator).");
      if (!Token.isUnresolved(t.lambdaArn) && !LAMBDA_ARN.test(t.lambdaArn)) throw new Error(`mcpLambdaTargets.${name}.lambdaArn must be a Lambda function ARN.`);
    }
    if (props.hitlStateMachineArn !== undefined && !Token.isUnresolved(props.hitlStateMachineArn) && !STATE_MACHINE_ARN.test(props.hitlStateMachineArn)) {
      throw new Error("hitlStateMachineArn must be an unqualified state machine ARN (pinned, not an alias or version).");
    }
    for (const t of Object.values(runtimeTargets)) {
      if (!Token.isUnresolved(t.runtimeArn) && !RUNTIME_ARN.test(t.runtimeArn)) throw new Error("runtimeArn must be an AgentCore Runtime ARN.");
    }

    // ---- tool schema bucket (the schemas the MCP Lambda targets read) --------------------------------
    this.toolSchemaBucket = new s3.Bucket(this, "ToolSchemas", {
      bucketName: `${prefix}-tool-schemas-${Aws.ACCOUNT_ID}-${Aws.REGION}`,
      encryption: s3.BucketEncryption.KMS,
      encryptionKey: kms.Key.fromKeyArn(this, "DataKey", props.kmsKeyArn),
      bucketKeyEnabled: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      objectOwnership: s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
      versioned: true,
      enforceSSL: true,
      // Terraform force_destroy. autoDeleteObjects empties the bucket, versions included, before it is deleted.
      ...(props.forceDestroy ? { removalPolicy: RemovalPolicy.DESTROY, autoDeleteObjects: true } : {}),
    });
    const bucketUri = (key: string): string => `s3://${this.toolSchemaBucket.bucketName}/${key}`;

    // ---- roles ---------------------------------------------------------------------------------------
    const trust = {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { Service: "bedrock-agentcore.amazonaws.com" },
          Action: "sts:AssumeRole",
          Condition: {
            StringEquals: { "aws:SourceAccount": account },
            ArnLike: { "aws:SourceArn": `arn:${partition}:bedrock-agentcore:${region}:${account}:gateway/*` },
          },
        },
      ],
    };
    this.policyEngine = new agentcore.CfnPolicyEngine(this, "PolicyEngine", {
      name: `${prefix}_policies`.replaceAll("-", "_"),
      description: "AgentCore Shield control-library policies",
      encryptionKeyArn: props.kmsKeyArn,
    });
    // The Gateway reads its policy engine and asks it for every decision. Without GetPolicyEngine, CreateGateway fails
    // (first live apply, 2026-12). Mirrors modules/gateway-policy/iam.tf.
    const usePolicyEngine = (gatewayName: string): object => ({
      Sid: "UsePolicyEngine", Effect: "Allow",
      Action: ["bedrock-agentcore:GetPolicyEngine", "bedrock-agentcore:AuthorizeAction", "bedrock-agentcore:PartiallyAuthorizeActions"],
      // AuthorizeAction is evaluated on the Gateway itself; its ARN ends in a service-chosen suffix, so each role is scoped
      // to the name of its own Gateway and not to the other one.
      Resource: [this.policyEngine.attrPolicyEngineArn, `${this.policyEngine.attrPolicyEngineArn}/*`, `arn:${partition}:bedrock-agentcore:${region}:${account}:gateway/${gatewayName}-*`],
    });
    const lambdaArns = [...new Set([props.requestInterceptorLambdaArn, props.responseInterceptorLambdaArn, ...Object.values(targets).map((t) => t.lambdaArn)])];
    // The engine holds temporal (Dogwood) policies, so the Gateway mints a workload access token for the caller's
    // policy session on every call ("Failed to get workload identity token", first live run). The Gateway's workload
    // identity is named after its ID. Mirrors modules/gateway-policy/iam.tf.
    const sessionIdentity = (gatewayName: string): object => ({
      Sid: "PolicySessionWorkloadIdentity", Effect: "Allow", Action: "bedrock-agentcore:GetWorkloadAccessToken",
      Resource: [
        `arn:${partition}:bedrock-agentcore:${region}:${account}:workload-identity-directory/default`,
        `arn:${partition}:bedrock-agentcore:${region}:${account}:workload-identity-directory/default/workload-identity/${gatewayName}-*`,
      ],
    });
    const mcpStatements: object[] = [
      usePolicyEngine(`${prefix}-mcp`),
      { Sid: "InvokeInterceptorsAndTools", Effect: "Allow", Action: "lambda:InvokeFunction", Resource: lambdaArns },
      sessionIdentity(`${prefix}-mcp`),
      // The guardrail forbid asks Bedrock Guardrails for a score during policy evaluation ("Insufficient Permissions for
      // Policy Evaluation", first live run). No resource-level permission (docs/adr/0001-wildcard-resources.md).
      { Sid: "EvaluatePolicyGuardrails", Effect: "Allow", Action: "bedrock:InvokeGuardrailChecks", Resource: "*" },
    ];
    if (props.hitlStateMachineArn !== undefined) {
      // Only StartExecution and DescribeExecution are exposed (spec 04): task tokens never reach an agent.
      // The ARN may be created in this same stack, so it can be a token: read the name with intrinsic functions then.
      const machineName = Token.isUnresolved(props.hitlStateMachineArn) ? Fn.select(6, Fn.split(":", props.hitlStateMachineArn)) : (props.hitlStateMachineArn.split(":")[6] as string);
      mcpStatements.push(
        { Sid: "StartHitlApproval", Effect: "Allow", Action: "states:StartExecution", Resource: props.hitlStateMachineArn },
        { Sid: "DescribeHitlApproval", Effect: "Allow", Action: "states:DescribeExecution", Resource: `arn:${partition}:states:${region}:${account}:execution:${machineName}:*` },
      );
    }
    mcpStatements.push(
      { Sid: "ReadToolSchemas", Effect: "Allow", Action: "s3:GetObject", Resource: `${this.toolSchemaBucket.bucketArn}/*` },
      {
        // No kms:ViaService condition: it denied CreateGateway (first live apply). Mirrors modules/gateway-policy/iam.tf.
        Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey"], Resource: props.kmsKeyArn,
      },
    );
    this.mcpGatewayRole = new iam.CfnRole(this, "McpGatewayRole", {
      roleName: `${prefix}-mcp-gateway`,
      assumeRolePolicyDocument: trust,
      policies: [{ policyName: "mcp-gateway", policyDocument: { Version: "2012-10-17", Statement: mcpStatements } }],
    });

    if (createHttp) {
      const httpStatements: object[] = [
        usePolicyEngine(`${prefix}-http`),
        { Sid: "InvokeInterceptors", Effect: "Allow", Action: "lambda:InvokeFunction", Resource: [props.requestInterceptorLambdaArn, props.responseInterceptorLambdaArn] },
        sessionIdentity(`${prefix}-http`),
      ];
      if (Object.keys(runtimeTargets).length > 0) {
        httpStatements.push({
          Sid: "InvokeRuntimeTargets", Effect: "Allow", Action: "bedrock-agentcore:InvokeAgentRuntime",
          Resource: Object.values(runtimeTargets).flatMap((t) => [t.runtimeArn, `${t.runtimeArn}/runtime-endpoint/*`]),
        });
      }
      if (props.memoryArn !== undefined) {
        httpStatements.push({
          Sid: "MemoryConnectorDataPlane", Effect: "Allow",
          Action: ["bedrock-agentcore:CreateEvent", "bedrock-agentcore:ListEvents", "bedrock-agentcore:GetEvent", "bedrock-agentcore:RetrieveMemoryRecords", "bedrock-agentcore:ListMemoryRecords"],
          Resource: props.memoryArn,
        });
      }
      httpStatements.push({
        // No kms:ViaService condition: it denied CreateGateway (first live apply). Mirrors modules/gateway-policy/iam.tf.
        Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey"], Resource: props.kmsKeyArn,
      });
      this.httpGatewayRole = new iam.CfnRole(this, "HttpGatewayRole", {
        roleName: `${prefix}-http-gateway`,
        assumeRolePolicyDocument: trust,
        policies: [{ policyName: "http-gateway", policyDocument: { Version: "2012-10-17", Statement: httpStatements } }],
      });
    }

    // ---- policy engine and Gateways ------------------------------------------------------------------
    const interceptors = [
      { interceptionPoints: ["REQUEST"], interceptor: { lambda: { arn: props.requestInterceptorLambdaArn } }, inputConfiguration: { passRequestHeaders: true } },
      // At most one REQUEST and one RESPONSE interceptor (spec 04), hence request-pipeline.
      { interceptionPoints: ["RESPONSE"], interceptor: { lambda: { arn: props.responseInterceptorLambdaArn } }, inputConfiguration: { passRequestHeaders: false } },
    ];
    const authorizer = { customJwtAuthorizer: { discoveryUrl: props.jwtDiscoveryUrl, allowedClients: [...props.jwtAllowedClients] } };
    const policyEngineConfiguration = { arn: this.policyEngine.attrPolicyEngineArn, mode: "ENFORCE" };

    this.mcpGateway = new agentcore.CfnGateway(this, "McpGateway", {
      name: `${prefix}-mcp`,
      description: "AgentCore Shield MCP tools",
      roleArn: this.mcpGatewayRole.attrArn,
      kmsKeyArn: props.kmsKeyArn,
      protocolType: "MCP",
      authorizerType: "CUSTOM_JWT",
      authorizerConfiguration: authorizer,
      protocolConfiguration: {
        mcp: {
          supportedVersions: [...(props.mcpSupportedVersions ?? ["2025-06-18", "2025-03-26"])],
          // Matches the Runtime max_lifetime and the 8h Dogwood window.
          sessionConfiguration: { sessionTimeoutInSeconds: sessionTimeout },
        },
      },
      interceptorConfigurations: interceptors,
      policyEngineConfiguration,
    });
    if (createHttp && this.httpGatewayRole) {
      this.httpGateway = new agentcore.CfnGateway(this, "HttpGateway", {
        name: `${prefix}-http`,
        description: "AgentCore Shield HTTP targets (Runtime agents, Memory connector)",
        roleArn: this.httpGatewayRole.attrArn,
        kmsKeyArn: props.kmsKeyArn,
        authorizerType: "CUSTOM_JWT",
        authorizerConfiguration: authorizer,
        interceptorConfigurations: interceptors,
        policyEngineConfiguration,
      });
    }

    // ---- targets -------------------------------------------------------------------------------------
    // MCP Lambda tools. Gateway tool names are <target>___<tool>, which the Cedar actions use.
    const schemaUploads = Object.entries(targets).map(([name, t]) => s3deploy.Source.data(`tool-schemas/${name}.json`, readFileSync(t.toolSchemaFile, "utf-8")));
    if (schemaUploads.length > 0) {
      new s3deploy.BucketDeployment(this, "ToolSchemaUpload", { sources: schemaUploads, destinationBucket: this.toolSchemaBucket, prune: false });
    }
    for (const [name, t] of Object.entries(targets)) {
      new agentcore.CfnGatewayTarget(this, `LambdaTarget-${name}`, {
        name,
        description: t.description,
        gatewayIdentifier: this.mcpGateway.attrGatewayIdentifier,
        credentialProviderConfigurations: [{ credentialProviderType: "GATEWAY_IAM_ROLE" }],
        targetConfiguration: {
          mcp: { lambda: { lambdaArn: t.lambdaArn, toolSchema: { s3: { uri: bucketUri(`tool-schemas/${name}.json`), bucketOwnerAccountId: account } } } },
        },
      });
    }
    // HITL approval (ASI09): the Step Functions connector with the pinned state machine. Only StartExecution
    // and DescribeExecution are enabled; SendTask* and GetExecutionHistory are not, so task tokens never reach an agent.
    if (props.hitlStateMachineArn !== undefined) {
      new agentcore.CfnGatewayTarget(this, "HitlTarget", {
        name: "hitl-approval",
        description: "Start a human approval and read its status. Task tokens are never exposed.",
        gatewayIdentifier: this.mcpGateway.attrGatewayIdentifier,
        credentialProviderConfigurations: [{ credentialProviderType: "GATEWAY_IAM_ROLE" }],
        targetConfiguration: {
          mcp: {
            connector: {
              enabled: ["StartExecution", "DescribeExecution"],
              source: { connectorId: "states" },
              configurations: [
                { name: "StartExecution", parameterValues: { stateMachineArn: props.hitlStateMachineArn } },
                { name: "DescribeExecution" },
              ],
            },
          },
        },
      });
    }
    // AgentCore Runtime agents behind the HTTP Gateway. Never attached to the MCP Gateway.
    if (this.httpGateway) {
      for (const [name, t] of Object.entries(runtimeTargets)) {
        new agentcore.CfnGatewayTarget(this, `RuntimeTarget-${name}`, {
          name,
          description: t.description,
          gatewayIdentifier: this.httpGateway.attrGatewayIdentifier,
          credentialProviderConfigurations: [{ credentialProviderType: "GATEWAY_IAM_ROLE", credentialProvider: { iamCredentialProvider: { service: "bedrock-agentcore" } } }],
          targetConfiguration: { http: { agentcoreRuntime: { arn: t.runtimeArn, qualifier: t.qualifier ?? "DEFAULT" } } },
        });
      }
    }

    // ---- control-library policies, one AgentCore policy per statement --------------------------------
    const policies = new Map<string, agentcore.CfnPolicy>();
    const rendered = (props.policyArtifactIds ?? DEFAULT_POLICY_ARTIFACTS).map((artifactId) =>
      props.controls.render(artifactId, { gateway_arn: this.mcpGateway.attrGatewayArn }),
    );
    assertUniqueNames(rendered.flatMap((r) => r.statements));
    // The actions this Gateway has. The engine refuses a statement that names any other action (first live apply), so a
    // statement for a tool without a target here (the pin-only schemas) is not created. Mirrors gateway-policy/policies.tf.
    const deployed = new Set<string>([
      ...Object.entries(targets).flatMap(([name, t]) => (JSON.parse(readFileSync(t.toolSchemaFile, "utf-8")) as Array<{ name: string }>).map((d) => `${name}___${d.name}`)),
      ...(props.hitlStateMachineArn !== undefined ? ["hitl-approval___StartExecution", "hitl-approval___DescribeExecution"] : []),
    ]);
    // A statement for one action is skipped when that tool has no target: there is nothing to guard. A statement for a list
    // of actions (the two tenant forbids) keeps the actions that exist and is skipped only when none does. It is never dropped
    // whole because one of its tools is missing: that would take a forbid off the tools that are there.
    const LIST = /action in \[[^\]]*\]/;
    const fitToTargets = (statement: string): string | undefined => {
      const actions = [...statement.matchAll(/AgentCore::Action::"([^"]+)"/g)].map((m) => m[1] as string);
      const kept = actions.filter((a) => deployed.has(a));
      if (!LIST.test(statement)) return kept.length === actions.length ? statement : undefined;
      if (kept.length === 0) return undefined;
      return statement.replace(LIST, `action in [${kept.map((a) => `AgentCore::Action::"${a}"`).join(", ")}]`);
    };
    const temporal: agentcore.CfnPolicy[] = [];
    for (const r of rendered) {
      const { artifact } = r;
      if (artifact.kind !== "policy" || !["definition.cedar", "definition.policy"].includes(artifact.apiTarget)) {
        throw new Error("Policy artifacts must target definition.cedar or definition.policy.");
      }
      const guardrailOk = artifact.file.startsWith("guardrails/") && artifact.validationMode === "IGNORE_ALL_FINDINGS";
      if (artifact.validationMode !== "FAIL_ON_ANY_FINDINGS" && !guardrailOk) {
        throw new Error("Control-library policies use FAIL_ON_ANY_FINDINGS; only guardrail statements may use IGNORE_ALL_FINDINGS (docs/PROJECT_CONTEXT.md).");
      }
      for (const s of r.statements) {
        if (artifact.validationMode === "IGNORE_ALL_FINDINGS" && !IGNORE_FINDINGS_STATEMENTS.includes(s.name)) {
          throw new Error(`Only ${IGNORE_FINDINGS_STATEMENTS.join(", ")} may use IGNORE_ALL_FINDINGS; ${s.name} is in ${artifact.file}.`);
        }
        const fitted = fitToTargets(s.statement);
        if (fitted === undefined) continue;
        const p = this.policy({ ...s, statement: fitted }, artifact.apiTarget, artifact.file, artifact.owasp, artifact.validationMode as string);
        policies.set(s.name, p);
        if (artifact.apiTarget === "definition.policy") temporal.push(p);
      }
    }
    // The engine checks a new statement against the whole engine: create the Dogwood and guardrail statements first.
    for (const [, p] of policies) {
      if (!temporal.includes(p)) for (const t of temporal) p.addResourceDependency(t);
    }
    this.policies = policies;
    this.statementNames = [...policies.keys()];
  }

  private policy(s: Statement, apiTarget: string, file: string, owasp: readonly string[], validationMode: string): agentcore.CfnPolicy {
    const policy = new agentcore.CfnPolicy(this, `Policy-${s.name}`, {
      name: s.name,
      description: `control-library/${file} (${owasp.join(", ")})`,
      policyEngineId: this.policyEngine.attrPolicyEngineId,
      validationMode,
      enforcementMode: "ACTIVE",
      // definition.cedar is standard Cedar; definition.policy carries the Guardrails and Dogwood (temporal) clauses.
      definition: apiTarget === "definition.cedar" ? { cedar: { statement: s.statement } } : { policy: { statement: s.statement } },
    });
    // An ENFORCE engine denies every call until the policies exist, so a partial deploy fails closed.
    policy.addResourceDependency(this.mcpGateway);
    return policy;
  }
}

