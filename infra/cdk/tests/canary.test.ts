// Canary: the same assertions as infra/terraform/modules/canary/tests, plus the stack wiring.
import { readFileSync } from "node:fs";
import { App, Stack } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { CANARY_SCRIPT, Canary, type CanaryProps } from "../lib/canary.js";
import { loadConfig } from "../lib/config.js";
import { ShieldStack } from "../lib/shield-stack.js";

const env = { account: "111122223333", region: "us-east-1" };
const KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555";
const TOPIC = "arn:aws:sns:us-east-1:111122223333:shield-alerts";
const URL = "https://abc123def4.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp";
type Resource = { Properties: Record<string, any> };
type Statement = Record<string, any>;

const canary = (extra: Partial<CanaryProps> = {}): Template => {
  const stack = new Stack(new App(), "t", { env });
  new Canary(stack, "Canary", { namePrefix: "shield", gatewayUrl: URL, alarmTopicArn: TOPIC, kmsKeyArn: KEY, ...extra });
  return Template.fromStack(stack);
};
const only = (t: Template, type: string): Resource => Object.values(t.findResources(type))[0] as Resource;
const statements = (t: Template): Statement[] => only(t, "AWS::IAM::Role").Properties["Policies"][0]["PolicyDocument"]["Statement"] as Statement[];
const sid = (all: Statement[], name: string): Statement => all.find((s) => s["Sid"] === name) as Statement;

describe("Canary", () => {
  it("runs the script every five minutes on a pinned runtime, starts, and keeps the handler of the build script", () => {
    const c = only(canary(), "AWS::Synthetics::Canary").Properties;
    expect(c).toMatchObject({
      Name: "shield-gw-canary", RuntimeVersion: "syn-python-selenium-14.0", StartCanaryAfterCreation: true,
      Schedule: { Expression: "rate(5 minutes)" },
      Code: { Handler: "gateway_canary.handler" },
      RunConfig: { TimeoutInSeconds: 60, MemoryInMB: 1024, ActiveTracing: false },
    });
  });

  it("runs the same bytes as the zip of the Terraform module", () => {
    const script = only(canary(), "AWS::Synthetics::Canary").Properties["Code"]["Script"] as string;
    expect(script).toBe(readFileSync(CANARY_SCRIPT, "utf-8").replace(/\r\n/g, "\n"));
  });

  it("gives the script only the settings it reads, and no secret", () => {
    const run = only(canary(), "AWS::Synthetics::Canary").Properties["RunConfig"];
    expect(run["EnvironmentVariables"]).toEqual({ GATEWAY_URL: URL, LATENCY_MS: "2000" });
  });

  it("encrypts the artifacts with the project key and expires them", () => {
    const t = canary();
    expect(only(t, "AWS::Synthetics::Canary").Properties["ArtifactConfig"]).toEqual({ S3Encryption: { EncryptionMode: "SSE_KMS", KmsKeyArn: KEY } });
    const bucket = only(t, "AWS::S3::Bucket").Properties;
    expect(bucket["BucketEncryption"]["ServerSideEncryptionConfiguration"][0]["ServerSideEncryptionByDefault"]).toEqual({ SSEAlgorithm: "aws:kms", KMSMasterKeyID: KEY });
    expect(bucket["PublicAccessBlockConfiguration"]).toEqual({ BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true });
    expect(bucket["LifecycleConfiguration"]["Rules"][0]["ExpirationInDays"]).toBe(30);
  });

  it("lets the role write only to its bucket, its logs and the Synthetics namespace", () => {
    const all = statements(canary());
    expect(sid(all, "WriteArtifacts")["Action"]).toEqual(["s3:PutObject"]);
    const metrics = sid(all, "PublishCanaryMetrics");
    expect(metrics["Action"]).toEqual(["cloudwatch:PutMetricData"]);
    expect(metrics["Condition"]).toEqual({ StringEquals: { "cloudwatch:namespace": "CloudWatchSynthetics" } });
    for (const s of all.filter((s) => s["Sid"] !== "PublishCanaryMetrics")) expect(JSON.stringify(s["Resource"])).not.toContain('"*"');
    for (const s of all) expect(JSON.stringify(s["Action"])).not.toMatch(/secretsmanager|bedrock-agentcore/);
  });

  it("alarms below the threshold for two runs and treats silence as failure", () => {
    const a = only(canary(), "AWS::CloudWatch::Alarm").Properties;
    expect(a).toMatchObject({
      AlarmName: "shield-canary-failure", MetricName: "SuccessPercent", Namespace: "CloudWatchSynthetics",
      Dimensions: [{ Name: "CanaryName", Value: "shield-gw-canary" }], ComparisonOperator: "LessThanThreshold",
      Threshold: 90, Period: 300, EvaluationPeriods: 2, DatapointsToAlarm: 2, TreatMissingData: "breaching",
      AlarmActions: [TOPIC], OKActions: [TOPIC],
    });
  });

  it("shows success, duration, failures and the alarm on the dashboard", () => {
    const d = only(canary(), "AWS::CloudWatch::Dashboard").Properties;
    expect(d["DashboardName"]).toBe("shield-canary");
    // The body is a join of strings and the partition token, so it is read as text.
    const body = JSON.stringify(d["DashboardBody"]);
    expect(body.match(/\\"type\\"/g)).toHaveLength(4);
    for (const m of ["SuccessPercent", "Duration", "Failed"]) expect(body).toContain(m);
    expect(body).toContain("shield-canary-failure");
  });

  it("follows scheduleMinutes in the schedule and the alarm period", () => {
    const t = canary({ scheduleMinutes: 1 });
    expect(only(t, "AWS::Synthetics::Canary").Properties["Schedule"]).toEqual({ Expression: "rate(1 minute)" });
    expect(only(t, "AWS::CloudWatch::Alarm").Properties["Period"]).toBe(60);
  });

  it("refuses a foreign or plain http gateway URL, a long prefix and a latency below 100 ms", () => {
    expect(() => canary({ gatewayUrl: "https://example.com/mcp" })).toThrow(/Gateway URL/);
    expect(() => canary({ gatewayUrl: "http://abc123def4.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp" })).toThrow(/Gateway URL/);
    expect(() => canary({ namePrefix: "agentcore-shield" })).toThrow(/21/);
    expect(() => canary({ latencyMs: 50 })).toThrow(/latencyMs/);
  });
});

describe("the whole stack", () => {
  const shield = (settings: object): Template => Template.fromStack(new ShieldStack(new App(), "s", { config: loadConfig(settings), env }));

  it("creates the canary only when asked, and points it at the MCP Gateway and the alerts topic", () => {
    expect(Object.keys(shield({}).findResources("AWS::Synthetics::Canary"))).toHaveLength(0);
    const t = shield({ createCanary: true, canaryLatencyMs: 1500 });
    t.resourceCountIs("AWS::Synthetics::Canary", 1);
    const props = only(t, "AWS::Synthetics::Canary").Properties;
    expect(props["RunConfig"]["EnvironmentVariables"]["LATENCY_MS"]).toBe("1500");
    expect(JSON.stringify(props["RunConfig"]["EnvironmentVariables"]["GATEWAY_URL"])).toContain("GatewayUrl");
    expect(JSON.stringify(only(t, "AWS::CloudWatch::Alarm").Properties["AlarmActions"])).toContain("Ref");
  });
});
