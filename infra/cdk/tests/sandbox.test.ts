// The sandbox profile (sandbox.context.example.json), with the same assertions as the "sandbox_profile" run of
// infra/terraform/tests/root.tftest.hcl, and the default profile that keeps protection on.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { App } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../lib/config.js";
import { ShieldStack } from "../lib/shield-stack.js";

const PACKAGE = resolve(__dirname, "..", "..", "terraform", "modules", "lambdas", "tests", "fixtures", "package");
const EXAMPLE = JSON.parse(readFileSync(resolve(__dirname, "..", "sandbox.context.example.json"), "utf-8")) as Record<string, unknown>;
const env = { account: "111122223333", region: "us-east-1" };
const shield = (settings: object): Template => Template.fromStack(new ShieldStack(new App(), "s", { config: loadConfig(settings), env }));
type Resource = { Properties: Record<string, unknown>; DeletionPolicy?: string };
const all = (t: Template, type: string): Resource[] => Object.values(t.findResources(type)) as Resource[];
// The bucket name is a token (account and Region), so the bucket is found by its construct path.
const toolSchemaBucket = (t: Template): Resource[] =>
  Object.entries(t.findResources("AWS::S3::Bucket")).filter(([id]) => id.startsWith("GatewayPolicyToolSchemas")).map(([, r]) => r as Resource);

describe("sandbox profile", () => {
  const t = shield({ ...EXAMPLE, lambdaPackageDir: PACKAGE });

  it("lets the user pool and the protected tables be deleted", () => {
    t.hasResourceProperties("AWS::Cognito::UserPool", { DeletionProtection: "INACTIVE" });
    const tables = all(t, "AWS::DynamoDB::Table");
    expect(tables.length).toBeGreaterThan(0);
    expect(tables.every((r) => r.Properties["DeletionProtectionEnabled"] !== true)).toBe(true);
  });

  it("uses the shortest key window", () => {
    const keys = all(t, "AWS::KMS::Key");
    expect(keys.length).toBeGreaterThan(0);
    expect(keys.every((r) => r.Properties["PendingWindowInDays"] === 7)).toBe(true);
  });

  it("empties and deletes the tool-schema bucket and deletes the Lambda log groups", () => {
    const bucket = toolSchemaBucket(t);
    expect(bucket).toHaveLength(1);
    expect(bucket[0]?.DeletionPolicy).toBe("Delete");
    expect(Object.keys(t.findResources("Custom::S3AutoDeleteObjects")).length).toBe(1);
    const lambdaLogs = all(t, "AWS::Logs::LogGroup").filter((r) => String(r.Properties["LogGroupName"]).startsWith("/aws/lambda/"));
    expect(lambdaLogs.length).toBeGreaterThan(0);
    expect(lambdaLogs.every((r) => r.DeletionPolicy === "Delete" && r.Properties["RetentionInDays"] === 1)).toBe(true);
  });

  it("creates nothing that locks, probes or alarms", () => {
    expect(Object.keys(t.findResources("AWS::CloudTrail::Trail"))).toHaveLength(0);
    expect(Object.keys(t.findResources("AWS::Synthetics::Canary"))).toHaveLength(0);
    // The drift dashboard of the security foundation is part of every profile, in both stacks.
    expect(Object.keys(t.findResources("AWS::CloudWatch::Dashboard")).filter((id) => id.startsWith("Slo"))).toHaveLength(0);
    expect(Object.keys(t.findResources("AWS::CloudWatch::Alarm")).filter((id) => id.startsWith("Slo"))).toHaveLength(0);
    expect(Object.keys(t.findResources("AWS::Organizations::Policy"))).toHaveLength(0);
  });
});

describe("default profile", () => {
  const t = shield({});

  it("keeps deletion protection, the 30-day key window and the retained bucket", () => {
    t.hasResourceProperties("AWS::Cognito::UserPool", { DeletionProtection: "ACTIVE" });
    expect(all(t, "AWS::KMS::Key").every((r) => r.Properties["PendingWindowInDays"] === 30)).toBe(true);
    const bucket = toolSchemaBucket(t);
    expect(bucket[0]?.DeletionPolicy).toBe("Retain");
    expect(Object.keys(t.findResources("Custom::S3AutoDeleteObjects"))).toHaveLength(0);
    expect(Object.keys(t.findResources("AWS::CloudWatch::Dashboard")).some((id) => id.startsWith("Slo")), "the SLO filter finds the SLO dashboard").toBe(true);
  });

  it("refuses a key window that KMS does not accept", () => {
    expect(() => shield({ kmsDeletionWindowDays: 6 })).toThrow(/7 to 30/);
  });
});
