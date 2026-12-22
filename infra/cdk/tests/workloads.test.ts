// McpTools, Hitl and RegistryPublisher: the same assertions as the Terraform module tests
// (infra/terraform/modules/{mcp-tools,hitl,registry-publisher}/tests), against the same fixture packages.
import { resolve } from "node:path";
import { App, Stack } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../lib/config.js";
import { ControlLibrary } from "../lib/control-renderer.js";
import { GdprErasure, type GdprErasureProps } from "../lib/gdpr-erasure.js";
import { Hitl, type HitlProps } from "../lib/hitl.js";
import { McpTools, type McpToolsProps } from "../lib/mcp-tools.js";
import { RegistryPublisher, type RegistryPublisherProps } from "../lib/registry-publisher.js";
import { CONTROL_LIBRARY_DIR, ShieldStack } from "../lib/shield-stack.js";

const PACKAGE = resolve(__dirname, "..", "..", "terraform", "modules", "lambdas", "tests", "fixtures", "package");
const PACKAGE_X86 = resolve(__dirname, "..", "..", "terraform", "modules", "lambdas", "tests", "fixtures", "package-x86");
const KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555";
const SIGN_KEY = "arn:aws:kms:us-east-1:111122223333:key/99999999-2222-3333-4444-555555555555";
const TOPIC = "arn:aws:sns:us-east-1:111122223333:shield-approvals";
const ADOT = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1";
const REGISTRY_ARN = "arn:aws:agent-registry:us-east-1:111122223333:registry/shieldregistry01";
const APPROVALS_ARN = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-approvals";
const env = { account: "111122223333", region: "us-east-1" };

type Resource = { Properties: Record<string, any> };
type Statement = Record<string, any>;

function build<P>(make: (stack: Stack) => void): Template {
  const stack = new Stack(new App(), "t", { env });
  make(stack);
  return Template.fromStack(stack);
}
const fn = (t: Template, name: string): Record<string, any> =>
  (Object.values(t.findResources("AWS::Lambda::Function")) as Resource[]).find((r) => r.Properties.FunctionName === name)?.Properties ?? {};
const vars = (t: Template, name: string): Record<string, string> => fn(t, name)["Environment"]["Variables"];
const statements = (t: Template, role: string, policy?: string): Statement[] => {
  const found = (Object.values(t.findResources("AWS::IAM::Role")) as Resource[]).find((r) => r.Properties.RoleName === role);
  const policies = found?.Properties.Policies as Array<{ PolicyName: string; PolicyDocument: { Statement: Statement[] } }>;
  return policies.filter((p) => policy === undefined || p.PolicyName === policy).flatMap((p) => p.PolicyDocument.Statement);
};
const sid = (all: Statement[], name: string): Statement => all.find((s) => s["Sid"] === name) as Statement;

// ---- McpTools ------------------------------------------------------------------------------------------
const tools = (extra: Partial<McpToolsProps> = {}): Template =>
  build((s) => new McpTools(s, "Tools", { namePrefix: "shield", packageDir: PACKAGE, kmsKeyArn: KEY, approvalsTableName: "shield-approvals", approvalsTableArn: APPROVALS_ARN, ...extra }));

describe("McpTools", () => {
  const t = tools();

  it("creates five encrypted tables with the keys the code uses", () => {
    const expected: Record<string, string> = { customers: "customerId", orders: "orderId", claims: "claimId", issues: "issueId", repo: "repoPath" };
    t.resourceCountIs("AWS::DynamoDB::Table", 5);
    for (const [name, key] of Object.entries(expected)) {
      t.hasResourceProperties("AWS::DynamoDB::Table", {
        TableName: `shield-tools-${name}`, BillingMode: "PAY_PER_REQUEST", KeySchema: [{ AttributeName: key, KeyType: "HASH" }],
        SSESpecification: { SSEEnabled: true, SSEType: "KMS", KMSMasterKeyId: KEY }, PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
      });
    }
  });

  it("names every table in the environment, with the approvals table", () => {
    expect(vars(t, "shield-mcp-tools")).toEqual({
      CUSTOMERS_TABLE: "shield-tools-customers", ORDERS_TABLE: "shield-tools-orders", CLAIMS_TABLE: "shield-tools-claims",
      ISSUES_TABLE: "shield-tools-issues", REPO_TABLE: "shield-tools-repo", APPROVALS_TABLE: "shield-approvals",
    });
    expect(fn(t, "shield-mcp-tools")["Handler"]).toBe("shield_mcp_lambdas.handler.lambda_handler");
  });

  it("gives the role least privilege by table and no wildcard", () => {
    const all = statements(t, "shield-mcp-tools", "tools");
    expect(sid(all, "ReadCustomersAndIssues")["Action"]).toEqual(["dynamodb:GetItem"]);
    expect(sid(all, "WriteRepoFiles")["Action"]).toEqual(["dynamodb:PutItem"]);
    expect(sid(all, "FindApprovalByTokenHash")["Resource"]).toBe(`${APPROVALS_ARN}/index/token-hash-index`);
    expect(all.some((s) => [s["Resource"]].flat().includes("*") || [s["Action"]].flat().some((a: string) => a.endsWith("*")))).toBe(false);
  });

  it("serves the adversarial fixtures, and takes ADOT, only when asked", () => {
    const on = tools({ enableAdversarialFixtures: true, adotLayerArn: ADOT });
    expect(vars(on, "shield-mcp-tools")).toMatchObject({ ADVERSARIAL_FIXTURES: "enabled", AWS_LAMBDA_EXEC_WRAPPER: "/opt/otel-instrument", OTEL_SERVICE_NAME: "shield-mcp-tools" });
    expect(Object.keys(vars(t, "shield-mcp-tools"))).not.toContain("ADVERSARIAL_FIXTURES");
  });

  it("gives the compliance check the pinned guardrail and only that one, as in Terraform", () => {
    const g = "arn:aws:bedrock:us-east-1:111122223333:guardrail/abcdefghij12";
    const on = tools({ guardrailArn: g, guardrailVersion: "3" });
    expect(vars(on, "shield-mcp-tools")).toMatchObject({ GUARDRAIL_ID: g, GUARDRAIL_VERSION: "3" });
    const s = sid(statements(on, "shield-mcp-tools", "tools"), "ApplyClaimGuardrail");
    expect(s["Action"]).toEqual(["bedrock:ApplyGuardrail"]);
    expect(s["Resource"]).toEqual([g]);
    expect(Object.keys(vars(t, "shield-mcp-tools"))).not.toContain("GUARDRAIL_ID");
    expect(statements(t, "shield-mcp-tools", "tools").some((x) => x["Sid"] === "ApplyClaimGuardrail")).toBe(false);
    expect(() => tools({ guardrailArn: g })).toThrow(/set together/);
  });

  it("grants the guardrail profile in every destination Region and the Automated Reasoning policy version", () => {
    const g = "arn:aws:bedrock:us-east-1:111122223333:guardrail/abc123";
    const ar = "arn:aws:bedrock:us-east-1:111122223333:automated-reasoning-policy/xyz:1";
    const on = tools({ guardrailArn: g, guardrailVersion: "3", guardrailProfileId: "us.guardrail.v1:0", automatedReasoningPolicyVersionArn: ar });
    const all = statements(on, "shield-mcp-tools", "tools");
    const resources = sid(all, "ApplyClaimGuardrail")["Resource"];
    expect(resources[0]).toBe(g);
    expect(JSON.stringify(resources[1])).toMatch(/:bedrock:\*:111122223333:guardrail-profile\/us\.guardrail\.v1:0/);
    expect(sid(all, "InvokeClaimReasoningPolicy")).toMatchObject({ Action: "bedrock:InvokeAutomatedReasoningPolicy", Resource: ar });
  });

  it.each([
    [{ packageDir: PACKAGE_X86 }, /built for x86_64/],
    [{ adotLayerArn: "not-an-arn" }, /layer version ARN/],
    [{ architecture: "mips" as never }, /architecture/],
  ] as Array<[Partial<McpToolsProps>, RegExp]>)("rejects %j", (extra, message) => {
    expect(() => tools(extra)).toThrow(message);
  });
});

// ---- Hitl ----------------------------------------------------------------------------------------------
const hitl = (extra: Partial<HitlProps> = {}): Template =>
  build((s) => new Hitl(s, "Hitl", {
    namePrefix: "shield", packageDir: PACKAGE, controls: new ControlLibrary(CONTROL_LIBRARY_DIR), kmsKeyArn: KEY, approvalTopicArn: TOPIC,
    jwtIssuer: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE", jwtAudience: ["example-client-id"], ...extra,
  }));

describe("Hitl", () => {
  const t = hitl();

  it("keeps approvals in a protected table with the two indexes the code queries", () => {
    t.hasResourceProperties("AWS::DynamoDB::Table", {
      TableName: "shield-approvals", DeletionProtectionEnabled: true, PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
      SSESpecification: { SSEEnabled: true, SSEType: "KMS", KMSMasterKeyId: KEY },
      KeySchema: [{ AttributeName: "approvalRequestId", KeyType: "HASH" }],
    });
    const table = (Object.values(t.findResources("AWS::DynamoDB::Table")) as Resource[])[0] as Resource;
    const indexes = table.Properties["GlobalSecondaryIndexes"] as Array<Record<string, any>>;
    expect(indexes.map((i) => i["IndexName"]).sort()).toEqual(["tenant-status-index", "token-hash-index"]);
    for (const i of indexes) expect(i["Projection"]["NonKeyAttributes"]).not.toEqual(expect.arrayContaining(["approvalToken"]));
  });

  it("renders the workflow from the control library with every token replaced", () => {
    const machines = Object.values(t.findResources("AWS::StepFunctions::StateMachine")) as Resource[];
    expect(machines).toHaveLength(1);
    const props = machines[0]?.Properties as Record<string, any>;
    expect(props["StateMachineType"]).toBe("STANDARD");
    expect(props["StateMachineName"]).toBe("shield-high-value-disbursement-hitl");
    const definition = JSON.stringify(props["DefinitionString"]);
    expect(definition).not.toContain("<<");
    expect(definition).toContain("shield-approvals");
    expect(definition).toContain("Fn::GetAtt");
  });

  it("logs errors only and never the execution data", () => {
    t.hasResourceProperties("AWS::StepFunctions::StateMachine", { LoggingConfiguration: Match.objectLike({ Level: "ERROR", IncludeExecutionData: false }) });
    t.hasResourceProperties("AWS::Logs::LogGroup", { LogGroupName: "/aws/vendedlogs/states/shield-high-value-disbursement-hitl", KmsKeyId: KEY });
  });

  it("limits the roles: the machine invokes one function; the callback answers tasks; the register only stores", () => {
    const machine = statements(t, "shield-high-value-disbursement-hitl");
    expect(sid(machine, "MarkExpired")["Action"]).toEqual(["dynamodb:UpdateItem"]);
    const callback = statements(t, "shield-hitl-callback", "callback");
    expect(sid(callback, "ReadAndDecideApprovals")["Action"]).toEqual(["dynamodb:GetItem", "dynamodb:UpdateItem"]);
    expect(sid(callback, "AnswerTheWaitingTask")["Action"]).toEqual(["states:SendTaskSuccess", "states:SendTaskFailure", "states:SendTaskHeartbeat"]);
    expect(callback.filter((s) => [s["Resource"]].flat().includes("*")).map((s) => s["Sid"])).toEqual(["AnswerTheWaitingTask"]); // ADR 0001
    const register = statements(t, "shield-hitl-register", "register");
    expect(sid(register, "StoreApproval")["Action"]).toEqual(["dynamodb:PutItem"]);
    expect(sid(register, "NotifyApprovers")["Resource"]).toBe(TOPIC);
    expect(vars(t, "shield-hitl-register")).toEqual({ APPROVALS_TABLE: "shield-approvals", APPROVAL_TOPIC_ARN: TOPIC });
    expect(vars(t, "shield-hitl-callback")).toEqual({ APPROVALS_TABLE: "shield-approvals", TENANT_CLAIM: "tenant_id", APPROVER_GROUP: "approvers" });
  });

  it("requires the JWT and the resource-server-prefixed approver scope on every route", () => {
    t.hasResourceProperties("AWS::ApiGatewayV2::Api", { ProtocolType: "HTTP" });
    t.hasResourceProperties("AWS::ApiGatewayV2::Authorizer", {
      AuthorizerType: "JWT", JwtConfiguration: { Issuer: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE", Audience: ["example-client-id"] },
    });
    const routes = Object.values(t.findResources("AWS::ApiGatewayV2::Route")) as Resource[];
    expect(routes.map((r) => r.Properties["RouteKey"]).sort()).toEqual(["GET /approvals/pending", "POST /approvals/{approvalRequestId}/decision", "POST /approvals/{approvalRequestId}/heartbeat"]);
    for (const r of routes) {
      expect(r.Properties["AuthorizationType"]).toBe("JWT");
      expect(r.Properties["AuthorizationScopes"]).toEqual(["agentcore-shield/hitl:approve"]); // Cognito issues the prefixed name
    }
    t.hasResourceProperties("AWS::Lambda::Permission", { Principal: "apigateway.amazonaws.com" });
  });

  it("knows the approver group, and the group name is checked", () => {
    expect(vars(t, "shield-hitl-callback")["APPROVER_GROUP"]).toBe("approvers");
    expect(vars(hitl({ approverGroup: "payment-approvers" }), "shield-hitl-callback")["APPROVER_GROUP"]).toBe("payment-approvers");
    expect(() => hitl({ approverGroup: "has space" })).toThrow(/approverGroup/);
  });

  it("uses a topic you give as it is and creates none", () => {
    expect(Object.keys(t.findResources("AWS::SNS::Topic"))).toHaveLength(0);
    expect(Object.keys(t.findResources("AWS::SNS::Subscription"))).toHaveLength(0);
  });

  it("creates an encrypted topic of its own, with the approvers subscribed, when none is given", () => {
    const own = hitl({ approvalTopicArn: undefined, approverEmails: ["approver@example.com", "second@example.com"] });
    own.hasResourceProperties("AWS::SNS::Topic", { TopicName: "shield-approvals", KmsMasterKeyId: KEY });
    const subs = Object.values(own.findResources("AWS::SNS::Subscription")) as Resource[];
    expect(subs.map((s) => s.Properties["Endpoint"]).sort()).toEqual(["approver@example.com", "second@example.com"]);
    for (const s of subs) expect(s.Properties["Protocol"]).toBe("email");
    const policy = (Object.values(own.findResources("AWS::SNS::TopicPolicy")) as Resource[])[0] as Resource;
    expect((policy.Properties["PolicyDocument"]["Statement"] as Statement[]).map((s) => [s["Sid"], s["Effect"]])).toEqual([["DenyInsecureTransport", "Deny"]]);
    expect(JSON.stringify(vars(own, "shield-hitl-register")["APPROVAL_TOPIC_ARN"])).toContain("ApprovalsTopic");
    expect(JSON.stringify(sid(statements(own, "shield-hitl-register", "register"), "NotifyApprovers")["Resource"])).toContain("ApprovalsTopic");
  });

  it("turns on ADOT in both functions and tracing on the machine", () => {
    const on = hitl({ adotLayerArn: ADOT });
    for (const name of ["shield-hitl-register", "shield-hitl-callback"]) expect(vars(on, name)["AWS_LAMBDA_EXEC_WRAPPER"]).toBe("/opt/otel-instrument");
    on.hasResourceProperties("AWS::StepFunctions::StateMachine", { TracingConfiguration: { Enabled: true } });
  });

  it.each([
    [{ jwtAudience: [] }, /jwtAudience/],
    [{ approverEmails: ["not-an-email"], approvalTopicArn: undefined }, /approverEmails/],
    [{ packageDir: PACKAGE_X86 }, /built for x86_64/],
    [{ logRetentionDays: 31 }, /logRetentionDays/],
  ] as Array<[Partial<HitlProps>, RegExp]>)("rejects %j", (extra, message) => {
    expect(() => hitl(extra)).toThrow(message);
  });
});

// ---- RegistryPublisher ---------------------------------------------------------------------------------
const publisher = (extra: Partial<RegistryPublisherProps> = {}): Template =>
  build((s) => new RegistryPublisher(s, "Publisher", {
    namePrefix: "shield", packageDir: PACKAGE, kmsKeyArn: KEY, registryId: "shieldregistry01", registryArn: REGISTRY_ARN,
    cardSigningKeyArn: SIGN_KEY, manifestKid: "shield-card-2026", ...extra,
  }));

describe("RegistryPublisher", () => {
  const t = publisher();

  it("keeps the bucket private, versioned and encrypted, and TLS only", () => {
    t.hasResourceProperties("AWS::S3::Bucket", {
      BucketName: "shield-registry-manifests-111122223333-us-east-1",
      PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
      VersioningConfiguration: { Status: "Enabled" },
      BucketEncryption: { ServerSideEncryptionConfiguration: [Match.objectLike({ ServerSideEncryptionByDefault: { SSEAlgorithm: "aws:kms", KMSMasterKeyID: KEY } })] },
    });
    const policy = (Object.values(t.findResources("AWS::S3::BucketPolicy")) as Resource[])[0] as Resource;
    const all = policy.Properties["PolicyDocument"]["Statement"] as Statement[];
    expect(all.map((s) => s["Sid"])).toEqual(["DenyInsecureTransport"]);
  });

  it("gives the function the Consumer reads, the card key signature and the manifests prefix only", () => {
    const all = statements(t, "shield-registry-publisher", "publisher");
    expect(sid(all, "ReadApprovedRecords")["Action"]).toEqual([
      "agent-registry:SearchDiscoverableRegistryRecords", "agent-registry:ListDiscoverableRegistryRecords", "agent-registry:BatchGetDiscoverableRegistryRecord",
    ]);
    expect(sid(all, "SignCards")).toMatchObject({ Action: ["kms:Sign", "kms:GetPublicKey"], Resource: SIGN_KEY });
    expect(JSON.stringify(sid(all, "ReadAndWriteManifests")["Resource"])).toContain("/manifests/*");
    expect(all.some((s) => [s["Resource"]].flat().includes("*"))).toBe(false);
  });

  it("sets what the handler requires", () => {
    const v = vars(t, "shield-registry-publisher");
    expect(v).toMatchObject({ REGISTRY_ID: "shieldregistry01", CARD_KMS_KEY_ID: SIGN_KEY, MANIFEST_KID: "shield-card-2026", S3_KMS_KEY_ID: KEY });
    expect(v["MANIFEST_BUCKET"]).toBeDefined();
    expect(Object.keys(v)).not.toContain("CLOUDFRONT_DISTRIBUTION_ID");
  });

  it("adds the invalidation and the origin access control policy with a distribution", () => {
    const cdn = publisher({ cloudfrontDistributionId: "E1EXAMPLE" });
    expect(vars(cdn, "shield-registry-publisher")["CLOUDFRONT_DISTRIBUTION_ID"]).toBe("E1EXAMPLE");
    expect(JSON.stringify(sid(statements(cdn, "shield-registry-publisher", "publisher"), "InvalidateCache")["Resource"])).toContain(":cloudfront::111122223333:distribution/E1EXAMPLE");
    const policy = (Object.values(cdn.findResources("AWS::S3::BucketPolicy")) as Resource[])[0] as Resource;
    expect((policy.Properties["PolicyDocument"]["Statement"] as Statement[]).map((s) => s["Sid"])).toContain("AllowCloudFrontRead");
  });

  it.each([
    [{ manifestKid: " " }, /manifestKid/],
    [{ maxDropFraction: 2 }, /maxDropFraction/],
    [{ packageDir: PACKAGE_X86 }, /built for x86_64/],
  ] as Array<[Partial<RegistryPublisherProps>, RegExp]>)("rejects %j", (extra, message) => {
    expect(() => publisher(extra)).toThrow(message);
  });
});

// ---- GdprErasure ---------------------------------------------------------------------------------------
// The same assertions as infra/terraform/modules/gdpr-erasure/tests, against the same fixture packages.
const MEMORY_ARN = "arn:aws:bedrock-agentcore:us-east-1:111122223333:memory/shield_memory-abc1234567";
const BASELINE_ARN = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-memory-baseline";
const RATE_ARN = "arn:aws:dynamodb:us-east-1:111122223333:table/shield-memory-write-rate";
const erasure = (extra: Partial<GdprErasureProps> = {}): Template =>
  build(
    (s) =>
      new GdprErasure(s, "Erasure", {
        namePrefix: "shield", packageDir: PACKAGE, kmsKeyArn: KEY, memoryId: "shield_memory-abc1234567", memoryArn: MEMORY_ARN,
        baselineTableName: "shield-memory-baseline", baselineTableArn: BASELINE_ARN, rateTableName: "shield-memory-write-rate", rateTableArn: RATE_ARN, ...extra,
      }),
  );
describe("GdprErasure", () => {
  it("keeps the audit table encrypted and protected, and never expires it", () => {
    const t = erasure();
    t.hasResourceProperties("AWS::DynamoDB::Table", {
      TableName: "shield-erasure-audit",
      KeySchema: [{ AttributeName: "requestId", KeyType: "HASH" }],
      DeletionProtectionEnabled: true,
      PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
      SSESpecification: { SSEEnabled: true, SSEType: "KMS", KMSMasterKeyId: KEY },
    });
    const table = Object.values(t.findResources("AWS::DynamoDB::Table"))[0] as Resource;
    expect(table.Properties["TimeToLiveSpecification"]).toBeUndefined();
  });
  it("gives the function the settings the handler reads, and the defaults", () => {
    const v = vars(erasure(), "shield-gdpr-erasure");
    expect(v).toMatchObject({
      MEMORY_ID: "shield_memory-abc1234567", BASELINE_TABLE: "shield-memory-baseline", RATE_TABLE: "shield-memory-write-rate",
      AUDIT_TABLE: "shield-erasure-audit", APPROVALS_MODE: "anonymize", NAMESPACE_TEMPLATE: "/tenants/{tenantId}/actors/{actorId}/",
    });
    expect(v).not.toHaveProperty("APPROVALS_TABLE");
  });
  it("names each table and the one Memory in the role, with no wildcard resource", () => {
    const all = statements(erasure(), "shield-gdpr-erasure", "erase");
    expect(sid(all, "Baseline")).toMatchObject({ Action: ["dynamodb:DeleteItem", "dynamodb:GetItem"], Resource: BASELINE_ARN });
    const memory = sid(all, "Memory");
    expect(memory["Resource"]).toBe(MEMORY_ARN);
    expect(memory["Action"]).toHaveLength(5);
    expect(memory["Action"]).not.toContain("bedrock-agentcore:*");
    expect(sid(all, "Approvals")).toBeUndefined();
    for (const s of all) expect(JSON.stringify(s["Resource"])).not.toContain('"*"');
  });
  it("may scan and update the approvals, and cannot delete them", () => {
    const t = erasure({ approvalsTableName: "shield-approvals", approvalsTableArn: APPROVALS_ARN });
    expect(vars(t, "shield-gdpr-erasure")["APPROVALS_TABLE"]).toBe("shield-approvals");
    expect(sid(statements(t, "shield-gdpr-erasure", "erase"), "Approvals")["Action"]).toEqual(["dynamodb:Scan", "dynamodb:UpdateItem"]);
  });
  it("refuses an approvals name without an ARN, an unknown mode and a bad namespace template", () => {
    expect(() => erasure({ approvalsTableName: "shield-approvals" })).toThrow(/together/);
    expect(() => erasure({ approvalsMode: "delete" as never })).toThrow(/approvalsMode/);
    expect(() => erasure({ namespaceTemplate: "tenants/{tenantId}" })).toThrow(/slash/);
  });
  it("hands out only the permission to invoke this function", () => {
    const stack = new Stack(new App(), "t", { env });
    const c = new GdprErasure(stack, "Erasure", {
      namePrefix: "shield", packageDir: PACKAGE, kmsKeyArn: KEY, memoryId: "m", memoryArn: MEMORY_ARN,
      baselineTableName: "b", baselineTableArn: BASELINE_ARN, rateTableName: "r", rateTableArn: RATE_ARN,
    });
    const doc = c.invokePolicy as { Statement: Array<{ Action: string[] }> };
    expect(doc.Statement).toHaveLength(1);
    expect(doc.Statement[0]?.Action).toEqual(["lambda:InvokeFunction"]);
  });
  it("flags a build for another architecture", () => {
    expect(() => erasure({ architecture: "x86_64" })).toThrow(/built for arm64/);
  });
});
// ---- the whole stack -----------------------------------------------------------------------------------
describe("the whole stack", () => {
  const shield = (settings: object): Template => Template.fromStack(new ShieldStack(new App(), "s", { config: loadConfig(settings), env }));
  const all = { createHitl: true, createMcpTools: true, createRegistryPublisher: true, registryManifestKid: "shield-card-2026", lambdaPackageDir: PACKAGE };

  it("wires the state machine, the tools Lambda and the publisher into the Gateway and the registry", () => {
    const t = shield(all);
    t.resourceCountIs("AWS::StepFunctions::StateMachine", 1);
    const targets = (Object.values(t.findResources("AWS::BedrockAgentCore::GatewayTarget")) as Resource[]).map((r) => r.Properties["Name"] as string);
    for (const name of ["customer-db", "finance-tools", "policy-auditor", "private-repo", "public-issue", "hitl-approval"]) expect(targets).toContain(name);
    for (const name of ["triage-tools", "memory-forensics"]) expect(targets).not.toContain(name); // pin-only schemas
    t.hasResourceProperties("AWS::Events::Rule", { Name: "shield-registry-publisher" });
    t.hasResourceProperties("AWS::S3::Bucket", { BucketName: "shield-registry-manifests-111122223333-us-east-1" });
  });

  it("gives ApplyGuardrail to the tools Lambda and to no runtime role", () => {
    const s = shield(all);
    const policies = Object.values(s.findResources("AWS::IAM::Policy")).concat(Object.values(s.findResources("AWS::IAM::Role")));
    const text = JSON.stringify(policies);
    expect(text).toContain("ApplyClaimGuardrail");
    expect(text).not.toContain('"Sid":"ApplyGuardrail"');
  });

  it("lets the approver scope be issued", () => {
    shield({}).hasResourceProperties("AWS::Cognito::UserPoolResourceServer", { Scopes: Match.arrayWith([Match.objectLike({ ScopeName: "hitl:approve" })]) });
  });

  it("creates the erasure Lambda when asked, with the guard tables, and the approvals when they exist", () => {
    const t = shield({ createLambdas: true, createHitl: true, createGdprErasure: true, erasureApprovalsMode: "keep", lambdaPackageDir: PACKAGE });
    t.hasResourceProperties("AWS::DynamoDB::Table", { TableName: "shield-erasure-audit" });
    const v = vars(t, "shield-gdpr-erasure");
    expect(v["APPROVALS_MODE"]).toBe("keep");
    expect(v["APPROVALS_TABLE"]).toBe("shield-approvals");
  });
  it("creates nothing that erases unless asked", () => {
    expect(Object.values(shield({}).findResources("AWS::Lambda::Function")).some((r) => (r as Resource).Properties.FunctionName === "shield-gdpr-erasure")).toBe(false);
  });
  it("refuses the erasure without the guard tables", () => {
    expect(() => shield({ createGdprErasure: true, lambdaPackageDir: PACKAGE })).toThrow(/createLambdas/);
  });
  it("refuses the tools without the approvals table", () => {
    expect(() => shield({ createMcpTools: true, lambdaPackageDir: PACKAGE })).toThrow(/createHitl/);
  });

  it("creates none of it by default", () => {
    const t = shield({});
    t.resourceCountIs("AWS::StepFunctions::StateMachine", 0);
    t.resourceCountIs("AWS::Lambda::Function", 0);
  });
});
