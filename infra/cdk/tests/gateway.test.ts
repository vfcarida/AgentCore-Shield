import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { App, Stack } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { ControlLibrary } from "../lib/control-renderer.js";
import { GatewayPolicy, IGNORE_FINDINGS_STATEMENTS, type GatewayPolicyProps } from "../lib/gateway-policy.js";
import { loadConfig } from "../lib/config.js";
import { CONTROL_LIBRARY_DIR, ShieldStack } from "../lib/shield-stack.js";

const REPO = resolve(__dirname, "..", "..", "..");
const KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555";
const DISCOVERY = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example/.well-known/openid-configuration";
const REQUEST = "arn:aws:lambda:us-east-1:111122223333:function:shield-request-pipeline";
const RESPONSE = "arn:aws:lambda:us-east-1:111122223333:function:shield-response-pii-scrubber";
const STATE_MACHINE = "arn:aws:states:us-east-1:111122223333:stateMachine:shield-hitl";
const RUNTIME = "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/shield_triage-AbC123";

function gateway(extra: Partial<GatewayPolicyProps> = {}): Template {
  const app = new App();
  const stack = new Stack(app, "gw", { env: { account: "111122223333", region: "us-east-1" } });
  new GatewayPolicy(stack, "GatewayPolicy", {
    namePrefix: "shield",
    controls: new ControlLibrary(CONTROL_LIBRARY_DIR),
    kmsKeyArn: KEY,
    jwtDiscoveryUrl: DISCOVERY,
    jwtAllowedClients: ["exampleclientid"],
    requestInterceptorLambdaArn: REQUEST,
    responseInterceptorLambdaArn: RESPONSE,
    ...extra,
  });
  return Template.fromStack(stack);
}

/** The policy names that the Terraform module test expects, read from its test file. */
function terraformPolicyNames(): { cedar: string[]; policy: string[] } {
  const text = readFileSync(join(REPO, "infra", "terraform", "modules", "gateway-policy", "tests", "gateway_policy.tftest.hcl"), "utf-8");
  const names = (marker: string): string[] => {
    const start = text.indexOf(marker);
    const block = text.slice(start, text.indexOf("])", start));
    return [...block.matchAll(/"([a-z0-9_]+)"/g)].map((m) => m[1] as string);
  };
  return { cedar: names("keys(aws_bedrockagentcore_policy.cedar)"), policy: names("keys(awscc_bedrockagentcore_policy.policy)") };
}

/** The five schemas the tools Lambda serves; triage-tools and memory-forensics are pin-only (no target). */
const SERVED = ["customer-db", "finance-tools", "policy-auditor", "private-repo", "public-issue"];
const servedTargets = Object.fromEntries(
  SERVED.map((name) => [name, { lambdaArn: "arn:aws:lambda:us-east-1:111122223333:function:shield-mcp-tools", toolSchemaFile: join(REPO, "tools", "mcp-lambdas", "schemas", `${name}.json`) }]),
);

describe("policies", () => {
  const t = gateway({ mcpLambdaTargets: servedTargets, hitlStateMachineArn: STATE_MACHINE });
  const policies = Object.values(t.findResources("AWS::BedrockAgentCore::Policy")) as Array<{ Properties: Record<string, any> }>;

  it("has the same policy names as the Terraform module", () => {
    const expected = terraformPolicyNames();
    const names = policies.map((p) => p.Properties.Name as string);
    expect(expected.cedar).toHaveLength(16);
    expect(expected.policy).toHaveLength(3);
    expect([...names].sort()).toEqual([...expected.cedar, ...expected.policy].sort());
  });

  it("carries standard Cedar in cedar policies and Guardrails and Dogwood in policy definitions, as in Terraform", () => {
    const withPolicy = policies.filter((p) => p.Properties.Definition.Policy !== undefined);
    const withCedar = policies.filter((p) => p.Properties.Definition.Cedar !== undefined);
    expect(withPolicy).toHaveLength(3);
    expect(withCedar).toHaveLength(policies.length - 3);
    const clauses = withPolicy.filter((p) => /when (guardrails|temporal)/.test(JSON.stringify(p.Properties.Definition.Policy.Statement)));
    expect(clauses).toHaveLength(3);
  });

  it("enforces every policy with FAIL_ON_ANY_FINDINGS, except the guardrail forbid", () => {
    // A forbid that invokes a guardrail is refused under FAIL_ON_ANY_FINDINGS (first live apply), so the guardrails/ file uses IGNORE_ALL_FINDINGS.
    const guardrail = policies.filter((p) => JSON.stringify(p.Properties.Definition).includes("when guardrails"));
    expect(guardrail.length).toBeGreaterThan(0);
    expect(guardrail.every((p) => p.Properties.ValidationMode === "IGNORE_ALL_FINDINGS")).toBe(true);
    const rest = policies.filter((p) => !guardrail.includes(p));
    expect(rest.every((p) => p.Properties.ValidationMode === "FAIL_ON_ANY_FINDINGS")).toBe(true);
    expect(policies.every((p) => p.Properties.EnforcementMode === "ACTIVE")).toBe(true);
  });

  it("skips the statements whose tools have no target", () => {
    const names = policies.map((p) => p.Properties.Name as string);
    expect(names.some((n) => n.startsWith("triage_") || n.startsWith("memory_forensics_"))).toBe(false);
    const fewer = Object.values(gateway().findResources("AWS::BedrockAgentCore::Policy")) as Array<{ Properties: Record<string, any> }>;
    expect(fewer.length).toBeLessThan(policies.length);
  });

  it("cuts a forbid for a list of tools to the tools that have a target, instead of dropping it", () => {
    const finance = Object.fromEntries(Object.entries(servedTargets).filter(([name]) => name === "finance-tools"));
    const only = Object.values(gateway({ mcpLambdaTargets: finance }).findResources("AWS::BedrockAgentCore::Policy")) as Array<{ Properties: Record<string, any> }>;
    for (const name of ["tenant_isolation_forbid_cross_tenant", "tenant_isolation_forbid_missing_tenant"]) {
      const policy = only.find((p) => p.Properties.Name === name);
      expect(policy, name).toBeDefined();
      const text = JSON.stringify(policy!.Properties.Definition.Cedar.Statement);
      expect([...text.matchAll(/AgentCore::Action::\\"([^\\]+)\\"/g)].map((m) => m[1]).sort()).toEqual(["finance-tools___disburse_payment", "finance-tools___process_refund"]);
      expect(text).not.toContain("private-repo___write");
    }
  });

  it("skips a forbid for a list of tools when none of them has a target", () => {
    const publicOnly = Object.fromEntries(Object.entries(servedTargets).filter(([name]) => name === "public-issue"));
    const names = (Object.values(gateway({ mcpLambdaTargets: publicOnly }).findResources("AWS::BedrockAgentCore::Policy")) as Array<{ Properties: Record<string, any> }>).map((p) => p.Properties.Name);
    expect(names).not.toContain("tenant_isolation_forbid_cross_tenant");
    expect(names).not.toContain("tenant_isolation_forbid_missing_tenant");
  });

  it("allows IGNORE_ALL_FINDINGS for the prompt-injection forbid only", () => {
    const ignoring = policies.filter((p) => p.Properties.ValidationMode === "IGNORE_ALL_FINDINGS").map((p) => p.Properties.Name);
    expect(ignoring).toEqual(IGNORE_FINDINGS_STATEMENTS);
  });

  it("scopes each Gateway role to its own Gateway name", () => {
    const resourcesOf = (logical: string): string => {
      const role = Object.entries(t.findResources("AWS::IAM::Role")).find(([id]) => id.includes(logical))![1] as { Properties: Record<string, any> };
      return JSON.stringify(role.Properties.Policies[0].PolicyDocument.Statement.find((x: Record<string, any>) => x.Sid === "UsePolicyEngine").Resource);
    };
    expect(resourcesOf("McpGatewayRole")).toContain("gateway/shield-mcp-*");
    expect(resourcesOf("McpGatewayRole")).not.toContain("gateway/shield-http-*");
    expect(resourcesOf("HttpGatewayRole")).toContain("gateway/shield-http-*");
    expect(resourcesOf("HttpGatewayRole")).not.toContain("gateway/shield-mcp-*");
  });

  it("names the MCP Gateway in every statement and leaves no token behind", () => {
    for (const p of policies) {
      const statement = JSON.stringify(p.Properties.Definition);
      expect(statement).not.toContain("<<");
      expect(statement).toMatch(/Fn::GetAtt|Fn::Join/);
    }
    expect(JSON.stringify(policies.map((p) => p.Properties.Definition))).toContain("McpGateway");
  });

  it("creates every policy after the MCP Gateway, so a partial deploy fails closed", () => {
    const all = t.findResources("AWS::BedrockAgentCore::Policy");
    expect(Object.values(all).every((r) => JSON.stringify((r as { DependsOn?: unknown }).DependsOn).includes("McpGateway"))).toBe(true);
  });
});

describe("gateways", () => {
  const t = gateway({ runtimeTargets: { triage: { runtimeArn: RUNTIME } } });

  it("segregates the MCP and HTTP Gateways and enforces the policy engine on both", () => {
    t.resourceCountIs("AWS::BedrockAgentCore::Gateway", 2);
    t.hasResourceProperties("AWS::BedrockAgentCore::Gateway", {
      Name: "shield-mcp", ProtocolType: "MCP", AuthorizerType: "CUSTOM_JWT",
      PolicyEngineConfiguration: { Mode: "ENFORCE", Arn: Match.anyValue() },
      ProtocolConfiguration: { Mcp: Match.objectLike({ SessionConfiguration: { SessionTimeoutInSeconds: 28800 } }) },
    });
    t.hasResourceProperties("AWS::BedrockAgentCore::Gateway", { Name: "shield-http", PolicyEngineConfiguration: { Mode: "ENFORCE", Arn: Match.anyValue() }, ProtocolType: Match.absent() });
  });

  it("uses one REQUEST and one RESPONSE interceptor, with headers only on the request", () => {
    t.hasResourceProperties("AWS::BedrockAgentCore::Gateway", {
      Name: "shield-mcp",
      InterceptorConfigurations: [
        { InterceptionPoints: ["REQUEST"], Interceptor: { Lambda: { Arn: REQUEST } }, InputConfiguration: { PassRequestHeaders: true } },
        { InterceptionPoints: ["RESPONSE"], Interceptor: { Lambda: { Arn: RESPONSE } }, InputConfiguration: { PassRequestHeaders: false } },
      ],
    });
  });

  it("trusts the AgentCore service for gateways of this account only", () => {
    t.hasResourceProperties("AWS::IAM::Role", {
      RoleName: "shield-mcp-gateway",
      AssumeRolePolicyDocument: { Statement: [Match.objectLike({ Principal: { Service: "bedrock-agentcore.amazonaws.com" }, Condition: { StringEquals: { "aws:SourceAccount": "111122223333" }, ArnLike: Match.anyValue() } })] },
    });
  });

  it("lets each Gateway mint the policy-session token for its own workload identity, and only the MCP Gateway score guardrails", () => {
    const statements = (logical: string): Array<Record<string, any>> =>
      (Object.entries(t.findResources("AWS::IAM::Role")).find(([id]) => id.includes(logical))![1] as { Properties: Record<string, any> }).Properties.Policies[0].PolicyDocument.Statement;
    const sid = (all: Array<Record<string, any>>, name: string) => all.find((s) => s.Sid === name);
    const mcp = statements("McpGatewayRole");
    const http = statements("HttpGatewayRole");
    expect(JSON.stringify(sid(mcp, "PolicySessionWorkloadIdentity")!.Resource)).toContain("workload-identity/shield-mcp-*");
    expect(JSON.stringify(sid(http, "PolicySessionWorkloadIdentity")!.Resource)).toContain("workload-identity/shield-http-*");
    expect(sid(mcp, "EvaluatePolicyGuardrails")).toMatchObject({ Action: "bedrock:InvokeGuardrailChecks", Resource: "*" });
    expect(sid(http, "EvaluatePolicyGuardrails")).toBeUndefined();
  });

  it("puts runtime targets on the HTTP Gateway only", () => {
    const targets = Object.values(t.findResources("AWS::BedrockAgentCore::GatewayTarget")) as Array<{ Properties: Record<string, any> }>;
    expect(targets).toHaveLength(1);
    const target = targets[0]!.Properties;
    expect(target.TargetConfiguration.Http.AgentcoreRuntime).toEqual({ Arn: RUNTIME, Qualifier: "DEFAULT" });
    expect(target.TargetConfiguration.Mcp).toBeUndefined();
    expect(JSON.stringify(target.GatewayIdentifier)).toContain("HttpGateway");
  });

  it("grants roles no wildcard action", () => {
    const roles = Object.values(t.findResources("AWS::IAM::Role")) as Array<{ Properties: { Policies: Array<{ PolicyDocument: { Statement: Array<{ Action: string | string[] }> } }> } }>;
    for (const role of roles) {
      for (const p of role.Properties.Policies) {
        for (const s of p.PolicyDocument.Statement) expect([s.Action].flat().some((a) => a === "*" || a.endsWith(":*"))).toBe(false);
      }
    }
  });

  it("can leave out the HTTP Gateway", () => {
    const off = gateway({ createHttpGateway: false });
    off.resourceCountIs("AWS::BedrockAgentCore::Gateway", 1);
  });
});

describe("human approval target", () => {
  it("exposes only StartExecution and DescribeExecution, pinned to the state machine", () => {
    const t = gateway({ hitlStateMachineArn: STATE_MACHINE });
    t.hasResourceProperties("AWS::BedrockAgentCore::GatewayTarget", {
      Name: "hitl-approval",
      TargetConfiguration: { Mcp: { Connector: { Enabled: ["StartExecution", "DescribeExecution"], Source: { ConnectorId: "states" },
        Configurations: [{ Name: "StartExecution", ParameterValues: { stateMachineArn: STATE_MACHINE } }, { Name: "DescribeExecution" }] } } },
    });
    expect(JSON.stringify(t.toJSON())).not.toMatch(/SendTask|GetExecutionHistory/);
  });

  it("grants the Gateway role start on the state machine and describe on its executions only", () => {
    const t = gateway({ hitlStateMachineArn: STATE_MACHINE });
    const json = JSON.stringify(t.toJSON());
    expect(json).toContain('"Sid":"StartHitlApproval"');
    expect(json).toContain("execution:shield-hitl:*");
  });

  it.each(["arn:aws:states:us-east-1:111122223333:stateMachine:*", "arn:aws:states:us-east-1:111122223333:stateMachine:m:alias", "not-an-arn"])("rejects %s", (arn) => {
    expect(() => gateway({ hitlStateMachineArn: arn })).toThrow(/state machine/);
  });
});

describe("MCP Lambda targets and the schema bucket", () => {
  const schema = join(REPO, "tools", "mcp-lambdas", "schemas", "finance-tools.json");
  const t = gateway({ mcpLambdaTargets: { "finance-tools": { lambdaArn: "arn:aws:lambda:us-east-1:111122223333:function:shield-finance", toolSchemaFile: schema, description: "Refunds and payments" } } });

  it("encrypts the bucket with the data key, blocks public access, versions it and refuses plain HTTP", () => {
    t.hasResourceProperties("AWS::S3::Bucket", {
      BucketEncryption: { ServerSideEncryptionConfiguration: [Match.objectLike({ BucketKeyEnabled: true, ServerSideEncryptionByDefault: { SSEAlgorithm: "aws:kms", KMSMasterKeyID: KEY } })] },
      PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
      VersioningConfiguration: { Status: "Enabled" },
    });
    expect(JSON.stringify(t.findResources("AWS::S3::BucketPolicy"))).toContain('"aws:SecureTransport":"false"');
  });

  it("points the target at the uploaded schema on the MCP Gateway", () => {
    t.hasResourceProperties("AWS::BedrockAgentCore::GatewayTarget", {
      Name: "finance-tools",
      CredentialProviderConfigurations: [{ CredentialProviderType: "GATEWAY_IAM_ROLE" }],
      TargetConfiguration: { Mcp: { Lambda: { LambdaArn: "arn:aws:lambda:us-east-1:111122223333:function:shield-finance", ToolSchema: { S3: Match.objectLike({ BucketOwnerAccountId: "111122223333" }) } } } },
    });
  });

  it.each(["a___b", "-bad", ""])("rejects the target name %j", (name) => {
    expect(() => gateway({ mcpLambdaTargets: { [name]: { lambdaArn: REQUEST, toolSchemaFile: schema } } })).toThrow(/Target names/);
  });
});

describe("input checks", () => {
  it.each([
    [{ jwtDiscoveryUrl: "http://x/.well-known/openid-configuration" }, /discovery|https/i],
    [{ jwtDiscoveryUrl: "https://x/other" }, /well-known/],
    [{ jwtAllowedClients: [] }, /allowed client/],
    [{ sessionTimeoutSeconds: 30000 }, /sessionTimeoutSeconds/],
    [{ requestInterceptorLambdaArn: "arn:aws:s3:::bucket" }, /Lambda function ARN/],
  ] as Array<[Partial<GatewayPolicyProps>, RegExp]>)("rejects %j", (extra, message) => {
    expect(() => gateway(extra)).toThrow(message);
  });
});

describe("the whole stack", () => {
  it("wires the user pool client and discovery URL into the MCP Gateway", () => {
    const stack = new ShieldStack(new App(), "s", { config: loadConfig(undefined), env: { account: "111122223333", region: "us-east-1" } });
    const t = Template.fromStack(stack);
    t.hasResourceProperties("AWS::BedrockAgentCore::Gateway", {
      Name: "shield-mcp",
      AuthorizerConfiguration: { CustomJWTAuthorizer: { AllowedClients: [{ Ref: Match.stringLikeRegexp("WebClient") }], DiscoveryUrl: Match.anyValue() } },
    });
  });
});
