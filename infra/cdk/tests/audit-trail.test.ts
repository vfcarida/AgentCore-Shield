// AuditTrail: the same assertions as infra/terraform/modules/audit-trail/tests, plus the stack wiring.
import { resolve } from "node:path";
import { App, Stack } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { AuditTrail, type AuditTrailProps } from "../lib/audit-trail.js";
import { loadConfig } from "../lib/config.js";
import { ShieldStack } from "../lib/shield-stack.js";

const PACKAGE = resolve(__dirname, "..", "..", "terraform", "modules", "lambdas", "tests", "fixtures", "package");
const env = { account: "111122223333", region: "us-east-1" };
type Resource = { Properties: Record<string, any> };
type Statement = Record<string, any>;

const audit = (extra: Partial<AuditTrailProps> = {}): Template => {
  const stack = new Stack(new App(), "t", { env });
  new AuditTrail(stack, "Audit", { namePrefix: "shield", ...extra });
  return Template.fromStack(stack);
};
const only = (t: Template, type: string): Resource => Object.values(t.findResources(type))[0] as Resource;
const policy = (t: Template): Statement[] => only(t, "AWS::S3::BucketPolicy").Properties["PolicyDocument"]["Statement"] as Statement[];
const sid = (all: Statement[], name: string): Statement => all.find((s) => s["Sid"] === name) as Statement;

describe("AuditTrail", () => {
  it("makes the bucket locked, versioned, private and encrypted with its own key", () => {
    const t = audit();
    t.hasResourceProperties("AWS::S3::Bucket", {
      BucketName: "shield-audit-111122223333-us-east-1",
      ObjectLockEnabled: true,
      VersioningConfiguration: { Status: "Enabled" },
      PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
      OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
    });
    const bucket = only(t, "AWS::S3::Bucket").Properties;
    const rule = bucket["BucketEncryption"]["ServerSideEncryptionConfiguration"][0];
    expect(rule["ServerSideEncryptionByDefault"]["SSEAlgorithm"]).toBe("aws:kms");
    expect(rule["ServerSideEncryptionByDefault"]["KMSMasterKeyID"]).toHaveProperty("Fn::GetAtt");
    t.hasResourceProperties("AWS::KMS::Key", { EnableKeyRotation: true, RotationPeriodInDays: 365 });
  });

  it("keeps files 90 days in GOVERNANCE mode by default and expires them with the lock", () => {
    const t = audit();
    const bucket = only(t, "AWS::S3::Bucket").Properties;
    expect(bucket["ObjectLockConfiguration"]).toEqual({ ObjectLockEnabled: "Enabled", Rule: { DefaultRetention: { Mode: "GOVERNANCE", Days: 90 } } });
    const rules = bucket["LifecycleConfiguration"]["Rules"] as Array<Record<string, any>>;
    expect(rules.find((r) => r["Id"] === "expire-after-retention")?.["ExpirationInDays"]).toBe(90);
  });

  it("can use COMPLIANCE mode and a longer expiry", () => {
    const bucket = only(audit({ objectLockMode: "COMPLIANCE", retentionDays: 400, expireAfterDays: 450 }), "AWS::S3::Bucket").Properties;
    expect(bucket["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]).toEqual({ Mode: "COMPLIANCE", Days: 400 });
    expect(bucket["LifecycleConfiguration"]["Rules"][0]["ExpirationInDays"]).toBe(450);
  });

  it("refuses an expiry before the lock ends, an unknown mode and a malformed resource type", () => {
    expect(() => audit({ retentionDays: 90, expireAfterDays: 30 })).toThrow(/expireAfterDays/);
    expect(() => audit({ objectLockMode: "NONE" as never })).toThrow(/objectLockMode/);
    expect(() => audit({ retentionDays: 0 })).toThrow(/retentionDays/);
    expect(() => audit({ dataEventResourceTypes: ["Bedrock"] })).toThrow(/AWS::Service::Resource/);
    expect(() => audit({ includeManagementEvents: false, dataEventResourceTypes: [] })).toThrow(/records nothing/);
  });

  it("denies insecure transport and the bypass of the retention, and lets only this trail write", () => {
    const all = policy(audit());
    expect(sid(all, "DenyInsecureTransport")["Effect"]).toBe("Deny");
    const bypass = sid(all, "DenyBypassOfRetention");
    expect(bypass["Effect"]).toBe("Deny");
    expect(bypass["Condition"]).toBeUndefined();
    const write = sid(all, "CloudTrailWritesTheLogs");
    expect(write["Action"]).toBe("s3:PutObject");
    expect(JSON.stringify(write["Resource"])).toContain("/AWSLogs/111122223333/*");
    for (const name of ["CloudTrailChecksTheBucket", "CloudTrailWritesTheLogs"]) {
      expect(JSON.stringify(sid(all, name)["Condition"]["StringEquals"]["aws:SourceArn"])).toContain(":cloudtrail:us-east-1:111122223333:trail/shield-audit");
    }
  });

  it("exempts only the named principals from the bypass deny", () => {
    const arn = "arn:aws:iam::111122223333:role/audit-break-glass";
    const bypass = sid(policy(audit({ bypassPrincipalArns: [arn] })), "DenyBypassOfRetention");
    expect(bypass["Condition"]).toEqual({ ArnNotLike: { "aws:PrincipalArn": [arn] } });
  });

  it("validates its files, uses the audit key, and records management and the Bedrock data events", () => {
    const t = audit();
    const trail = only(t, "AWS::CloudTrail::Trail").Properties;
    expect(trail).toMatchObject({ TrailName: "shield-audit", IsLogging: true, EnableLogFileValidation: true, IsMultiRegionTrail: false, IncludeGlobalServiceEvents: true });
    expect(trail["KMSKeyId"]).toHaveProperty("Fn::GetAtt");
    const selectors = trail["AdvancedEventSelectors"] as Array<Record<string, any>>;
    expect(selectors.map((s) => s["Name"]).sort()).toEqual(["Bedrock and AgentCore data events", "Management events"]);
    const data = selectors.find((s) => s["Name"] === "Bedrock and AgentCore data events") as Record<string, any>;
    const types = data["FieldSelectors"].find((f: Record<string, any>) => f["Field"] === "resources.type")["Equals"] as string[];
    expect(types).toEqual(expect.arrayContaining(["AWS::BedrockAgentCore::Gateway", "AWS::BedrockAgentCore::Memory", "AWS::Bedrock::Model"]));
  });

  it("records no data events with an empty list, and writes through the bucket policy first", () => {
    const t = audit({ dataEventResourceTypes: [] });
    const names = (only(t, "AWS::CloudTrail::Trail").Properties["AdvancedEventSelectors"] as Array<Record<string, any>>).map((s) => s["Name"]);
    expect(names).toEqual(["Management events"]);
    expect(only(t, "AWS::CloudTrail::Trail")).toHaveProperty("DependsOn");
  });

  it("lets only CloudTrail use the key, for this trail", () => {
    const key = only(audit(), "AWS::KMS::Key").Properties["KeyPolicy"]["Statement"] as Statement[];
    const trail = sid(key, "CloudTrailEncrypts");
    expect(trail["Principal"]).toEqual({ Service: "cloudtrail.amazonaws.com" });
    expect(trail["Action"]).toEqual(["kms:GenerateDataKey*", "kms:DescribeKey"]);
    expect(JSON.stringify(trail["Condition"]["StringEquals"]["aws:SourceArn"])).toContain(":cloudtrail:us-east-1:111122223333:trail/shield-audit");
  });
});

describe("the whole stack", () => {
  const shield = (settings: object): Template => Template.fromStack(new ShieldStack(new App(), "s", { config: loadConfig(settings), env }));

  it("creates the trail only when asked", () => {
    expect(Object.keys(shield({}).findResources("AWS::CloudTrail::Trail"))).toHaveLength(0);
    const t = shield({ createAuditTrail: true, auditObjectLockMode: "COMPLIANCE", auditRetentionDays: 120 });
    t.resourceCountIs("AWS::CloudTrail::Trail", 1);
    expect(only(t, "AWS::S3::Bucket").Properties).toBeDefined();
    const locked = Object.values(t.findResources("AWS::S3::Bucket")).find((b) => (b as Resource).Properties["ObjectLockEnabled"]) as Resource;
    expect(locked.Properties["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]).toEqual({ Mode: "COMPLIANCE", Days: 120 });
  });

  it("gives the log retention to the Lambda functions the stack creates", () => {
    const t = shield({ createLambdas: true, createHitl: true, logRetentionDays: 90, lambdaPackageDir: PACKAGE });
    const groups = Object.values(t.findResources("AWS::Logs::LogGroup")) as Resource[];
    const lambdaGroups = groups.filter((g) => String(g.Properties["LogGroupName"]).startsWith("/aws/lambda/"));
    expect(lambdaGroups.length).toBeGreaterThanOrEqual(3);
    for (const g of lambdaGroups) expect(g.Properties["RetentionInDays"]).toBe(90);
  });

  it("refuses a log retention that CloudWatch Logs does not accept", () => {
    expect(() => shield({ createLambdas: true, logRetentionDays: 8, lambdaPackageDir: PACKAGE })).toThrow(/logRetentionDays/);
  });
});
