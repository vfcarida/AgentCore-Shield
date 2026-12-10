import { App, Stack } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../lib/config.js";
import { ControlLibrary } from "../lib/control-renderer.js";
import { MemoryS3Vectors, type MemoryS3VectorsProps } from "../lib/memory-s3vectors.js";
import { CONTROL_LIBRARY_DIR, ShieldStack } from "../lib/shield-stack.js";

const KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555";
const GATEWAY = "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-http-abc123";
const GATEWAY_ROLE = "arn:aws:iam::111122223333:role/shield-http-gateway";
const WRITER = "arn:aws:iam::111122223333:role/shield-seeder";

function memory(extra: Partial<MemoryS3VectorsProps> = {}): Template {
  const stack = new Stack(new App(), "m", { env: { account: "111122223333", region: "us-east-1" } });
  new MemoryS3Vectors(stack, "Memory", {
    namePrefix: "shield-dev",
    controls: new ControlLibrary(CONTROL_LIBRARY_DIR),
    kmsKeyArn: KEY,
    memoryGatewayArn: GATEWAY,
    memoryGatewayRoleArn: GATEWAY_ROLE,
    vectorBucketName: "shield-vectors",
    vectorWriterRoleArns: [WRITER],
    ...extra,
  });
  return Template.fromStack(stack);
}

describe("Memory", () => {
  const t = memory();

  it("is encrypted, expires events in 30 days, and keeps the tenantid namespace key", () => {
    t.hasResourceProperties("AWS::BedrockAgentCore::Memory", {
      Name: "shield_dev_memory", EventExpiryDuration: 30, EncryptionKeyArn: KEY,
      NamespaceKeys: [{ Key: "tenantid", Validation: { RegexPattern: "^[a-z0-9][a-z0-9-]{0,62}$" } }],
    });
  });

  it("declares the episodic strategy with reflections under the episodes namespace", () => {
    t.hasResourceProperties("AWS::BedrockAgentCore::Memory", {
      MemoryStrategies: [{
        EpisodicMemoryStrategy: {
          Name: "shield_dev_memory_episodic",
          NamespaceTemplates: ["/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/"],
          ReflectionConfiguration: { NamespaceTemplates: ["/tenants/{tenantid}/actors/{actorId}/"] },
        },
      }],
    });
  });

  it("limits Memory data to the Gateway with the control-library resource policy", () => {
    const [policy] = Object.values(t.findResources("AWS::BedrockAgentCore::ResourcePolicy")) as Array<{ Properties: { Policy: unknown } }>;
    const text = JSON.stringify(policy?.Properties.Policy);
    expect(text).toContain(GATEWAY_ROLE);
    expect(text).toContain(GATEWAY);
    expect(text).not.toContain("<<");
  });
});

describe("S3 Vectors", () => {
  const t = memory();

  it("creates an encrypted bucket and a 1024-dimension float32 cosine index", () => {
    t.hasResourceProperties("AWS::S3Vectors::VectorBucket", { VectorBucketName: "shield-vectors", EncryptionConfiguration: { SseType: "aws:kms", KmsKeyArn: KEY } });
    t.hasResourceProperties("AWS::S3Vectors::Index", {
      IndexName: "shield-rag", DataType: "float32", Dimension: 1024, DistanceMetric: "cosine",
      MetadataConfiguration: { NonFilterableMetadataKeys: ["text", "sourceUri"] },
    });
  });

  it("denies reads outside the reader and writer roles and writes outside the writer roles", () => {
    const [policy] = Object.values(t.findResources("AWS::S3Vectors::VectorBucketPolicy")) as Array<{ Properties: { Policy: { Statement: Array<{ Sid: string; Condition: { ArnNotLike: Record<string, string[]> } }> } } }>;
    const byId = Object.fromEntries((policy?.Properties.Policy.Statement ?? []).map((s) => [s.Sid, s]));
    expect(byId["DenyReadsOutsideAllowedRoles"]?.Condition.ArnNotLike["aws:PrincipalArn"]).toEqual([WRITER]);
    expect(byId["DenyWritesOutsideWriterRoles"]?.Condition.ArnNotLike["aws:PrincipalArn"]).toEqual([WRITER]);
    const withReader = memory({ vectorReaderRoleArns: ["arn:aws:iam::111122223333:role/shield-rt"] });
    const [p2] = Object.values(withReader.findResources("AWS::S3Vectors::VectorBucketPolicy")) as Array<{ Properties: { Policy: { Statement: Array<{ Sid: string; Condition: { ArnNotLike: Record<string, string[]> } }> } } }>;
    expect(p2?.Properties.Policy.Statement[0]?.Condition.ArnNotLike["aws:PrincipalArn"]).toEqual(["arn:aws:iam::111122223333:role/shield-rt", WRITER]);
    expect(p2?.Properties.Policy.Statement[1]?.Condition.ArnNotLike["aws:PrincipalArn"]).toEqual([WRITER]); // readers cannot write
  });
});

describe("input checks (the Terraform validations)", () => {
  it.each([
    [{ eventExpiryDays: 6 }, /7 to 365/],
    [{ eventExpiryDays: 366 }, /7 to 365/],
    [{ eventExpiryDays: 30.5 }, /whole number/],
    [{ namespaceKeys: [{ key: "TenantId", regexPattern: "^x$" }] }, /Namespace keys/],
    [{ namespaceKeys: [{ key: "tenantid", regexPattern: "" }] }, /Namespace keys/],
    [{ vectorBucketName: "Bad_Name" }, /vectorBucketName/],
    [{ vectorWriterRoleArns: [] }, /writer role/],
    [{ memoryGatewayArn: undefined }, /memoryGatewayArn/],
    [{ strategies: { a: { type: "EPISODIC", namespaceTemplates: ["no-slashes"] } } }, /start and end with \//],
    [{ strategies: { a: { type: "EPISODIC", namespaceTemplates: ["/a/b/"], reflectionNamespaceTemplates: ["/x/"] } } }, /prefix/],
    [{ strategies: { a: { type: "CUSTOM", namespaceTemplates: ["/a/"] } } }, /CUSTOM/],
  ] as Array<[Partial<MemoryS3VectorsProps>, RegExp]>)("rejects %j", (extra, message) => {
    expect(() => memory(extra)).toThrow(message);
  });

  it("allows at most six strategies", () => {
    const six = Object.fromEntries(Array.from({ length: 7 }, (_, i) => [`s${i}`, { type: "SEMANTIC" as const, namespaceTemplates: [`/s${i}/`] }]));
    expect(() => memory({ strategies: six })).toThrow(/at most 6/);
    expect(() => memory({ strategies: Object.fromEntries(Object.entries(six).slice(0, 6)) })).not.toThrow();
  });

  it("orders strategies by key, like the Terraform chain", () => {
    const t = memory({ strategies: { b: { type: "SEMANTIC", namespaceTemplates: ["/b/"] }, a: { type: "SUMMARIZATION", namespaceTemplates: ["/a/"] } } });
    const [m] = Object.values(t.findResources("AWS::BedrockAgentCore::Memory")) as Array<{ Properties: { MemoryStrategies: Array<Record<string, { Name: string }>> } }>;
    expect(m?.Properties.MemoryStrategies.map((s) => Object.values(s)[0]?.Name)).toEqual(["shield_dev_memory_a", "shield_dev_memory_b"]);
  });
});

describe("the whole stack", () => {
  it("lets the HTTP Gateway role reach the Memory and the Memory policy name the Gateway, without a cycle", () => {
    const stack = new ShieldStack(new App(), "s", { config: loadConfig(undefined), env: { account: "111122223333", region: "us-east-1" } });
    const t = Template.fromStack(stack);
    const json = JSON.stringify(t.toJSON());
    expect(json).toContain("MemoryConnectorDataPlane");
    const [policy] = Object.values(t.findResources("AWS::BedrockAgentCore::ResourcePolicy")) as Array<{ Properties: { Policy: unknown } }>;
    expect(JSON.stringify(policy?.Properties.Policy)).toMatch(/HttpGateway/);
    t.hasResourceProperties("AWS::BedrockAgentCore::Memory", { EncryptionKeyArn: Match.anyValue() });
  });

  it("skips the Memory policy when there is no HTTP Gateway", () => {
    const stack = new ShieldStack(new App(), "s", { config: loadConfig({ createHttpGateway: false }), env: { account: "111122223333", region: "us-east-1" } });
    Template.fromStack(stack).resourceCountIs("AWS::BedrockAgentCore::ResourcePolicy", 0);
  });
});
