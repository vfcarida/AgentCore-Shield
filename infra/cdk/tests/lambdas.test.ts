import { resolve } from "node:path";
import { App, Stack } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../lib/config.js";
import { Lambdas, type LambdasProps } from "../lib/lambdas.js";
import { ShieldStack } from "../lib/shield-stack.js";

// The same fixture packages as the Terraform module test, so both stacks read identical input.
const PACKAGE = resolve(__dirname, "..", "..", "terraform", "modules", "lambdas", "tests", "fixtures", "package");
const PACKAGE_X86 = resolve(__dirname, "..", "..", "terraform", "modules", "lambdas", "tests", "fixtures", "package-x86");
const KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555";
const TOPIC = "arn:aws:sns:us-east-1:111122223333:shield-alerts";
const ADOT = "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0:1";
const env = { account: "111122223333", region: "us-east-1" };

function lambdas(extra: Partial<LambdasProps> = {}): Template {
  const stack = new Stack(new App(), "l", { env });
  new Lambdas(stack, "Lambdas", { namePrefix: "shield", packageDir: PACKAGE, kmsKeyArn: KEY, alertTopicArn: TOPIC, gatewayName: "shield-mcp", ...extra });
  return Template.fromStack(stack);
}

type Resource = { Properties: Record<string, any> };
const fn = (t: Template, name: string): Record<string, any> =>
  (Object.values(t.findResources("AWS::Lambda::Function")) as Resource[]).find((r) => r.Properties.FunctionName === name)?.Properties ?? {};

describe("functions", () => {
  const t = lambdas();

  it("run Python 3.12 on arm64 with no layer and no tracing by default", () => {
    for (const name of ["shield-request-pipeline", "shield-response-pii-scrubber"]) {
      const f = fn(t, name);
      expect(f["Runtime"]).toBe("python3.12");
      expect(f["Architectures"]).toEqual(["arm64"]);
      expect(f["Layers"]).toBeUndefined();
      expect(f["TracingConfig"]).toEqual({ Mode: "PassThrough" });
      expect(f["LoggingConfig"]["LogFormat"]).toBe("JSON");
      expect(f["KmsKeyArn"]).toBe(KEY);
    }
  });

  it("use the handlers from the build manifest", () => {
    expect(fn(t, "shield-request-pipeline")["Handler"]).toBe("request_pipeline.handler.lambda_handler");
    expect(fn(t, "shield-response-pii-scrubber")["Handler"]).toBe("response_pii_scrubber.handler.lambda_handler");
  });

  it("set no OpenTelemetry variable without the layer, because the wrapper would fail to start", () => {
    const vars = fn(t, "shield-request-pipeline")["Environment"]["Variables"] as Record<string, string>;
    expect(Object.keys(vars).filter((k) => k.startsWith("OTEL_") || k === "AWS_LAMBDA_EXEC_WRAPPER")).toEqual([]);
  });

  it("configure the guards the way the Terraform module does", () => {
    expect(fn(t, "shield-request-pipeline")["Environment"]["Variables"]).toEqual({
      GATEWAY_NAME: "shield-mcp", PIN_STORE: "ssm", PIN_SSM_PARAMETER: "/shield/pins/mcp-tools",
      TOOL_SCHEMA_BUCKETS: "shield-tool-schemas-111122223333-us-east-1", ALERT_TOPIC_ARN: TOPIC,
      BASELINE_TABLE: "shield-memory-baseline", RATE_TABLE: "shield-memory-write-rate",
    });
    expect(fn(t, "shield-response-pii-scrubber")["Environment"]["Variables"]).toEqual({ SHIELD_LAMBDA: "response-pii-scrubber" });
  });

  it("time out as set and use 512 MB", () => {
    expect(fn(t, "shield-request-pipeline")["Timeout"]).toBe(15);
    expect(fn(t, "shield-response-pii-scrubber")["Timeout"]).toBe(10);
    expect(fn(t, "shield-request-pipeline")["MemorySize"]).toBe(512);
  });
});

describe("data", () => {
  const t = lambdas();

  it("keeps the baseline table safe and gives the rate table a TTL", () => {
    t.hasResourceProperties("AWS::DynamoDB::Table", {
      TableName: "shield-memory-baseline", BillingMode: "PAY_PER_REQUEST", DeletionProtectionEnabled: true,
      PointInTimeRecoverySpecification: { PointInTimeRecoveryEnabled: true },
      SSESpecification: { SSEEnabled: true, SSEType: "KMS", KMSMasterKeyId: KEY },
    });
    t.hasResourceProperties("AWS::DynamoDB::Table", {
      TableName: "shield-memory-write-rate", BillingMode: "PAY_PER_REQUEST",
      KeySchema: [{ AttributeName: "pk", KeyType: "HASH" }, { AttributeName: "sk", KeyType: "RANGE" }],
      TimeToLiveSpecification: { AttributeName: "ttl", Enabled: true },
      SSESpecification: { SSEEnabled: true, SSEType: "KMS", KMSMasterKeyId: KEY },
    });
  });

  it("stores the tool fingerprints in an SSM parameter", () => {
    t.hasResourceProperties("AWS::SSM::Parameter", { Name: "/shield/pins/mcp-tools", Type: "String", Tier: "Standard", Value: Match.stringLikeRegexp("finance-tools___process_refund") });
  });

  it("encrypts the log groups with the data key and expires them", () => {
    const groups = Object.values(t.findResources("AWS::Logs::LogGroup")) as Resource[];
    expect(groups).toHaveLength(3); // the two interceptors and the tenant claim trigger
    for (const g of groups) expect(g.Properties).toMatchObject({ RetentionInDays: 30, KmsKeyId: KEY });
  });
});

describe("roles", () => {
  const t = lambdas();
  const policies = (name: string): Array<{ policyName: string; statements: Array<Record<string, any>> }> =>
    ((Object.values(t.findResources("AWS::IAM::Role")) as Resource[]).find((r) => r.Properties.RoleName === name)?.Properties.Policies as Array<{ PolicyName: string; PolicyDocument: { Statement: Array<Record<string, any>> } }>)
      .map((p) => ({ policyName: p.PolicyName, statements: p.PolicyDocument.Statement }));

  it("lets the request interceptor read the pins, the schemas of its Gateway only, and nothing wider than needed", () => {
    const all = policies("shield-request-pipeline").flatMap((p) => p.statements);
    const sids = all.map((s) => s["Sid"]);
    expect(sids).toEqual(expect.arrayContaining(["ReadPins", "ListGateways", "ReadGatewayTargets", "ReadToolSchemas", "Baseline", "WriteRate", "Embed", "Alert", "UseDataKey"]));
    expect(JSON.stringify(all.find((s) => s["Sid"] === "ReadToolSchemas")?.["Resource"])).toContain(":s3:::shield-tool-schemas-111122223333-us-east-1/tool-schemas/*");
    expect(JSON.stringify(all.find((s) => s["Sid"] === "Embed")?.["Resource"])).toContain(":bedrock:us-east-1::foundation-model/amazon.titan-embed-text-v2:0");
    const wild = all.filter((s) => [s["Resource"]].flat().includes("*")).map((s) => s["Sid"]);
    expect(wild).toEqual(["ListGateways"]); // docs/adr/0001-wildcard-resources.md
    expect(all.some((s) => [s["Action"]].flat().some((a: string) => a === "*" || a.endsWith(":*")))).toBe(false);
  });

  it("gives the response interceptor its own logs only", () => {
    const all = policies("shield-response-pii-scrubber").flatMap((p) => p.statements);
    expect(all.map((s) => s["Sid"])).toEqual(["DecryptEnvironment", "WriteOwnLogs"]); // the key for its own environment, and its own logs
  });

  it("trusts the Lambda service for this account only", () => {
    t.hasResourceProperties("AWS::IAM::Role", { RoleName: "shield-request-pipeline", AssumeRolePolicyDocument: { Statement: [Match.objectLike({ Principal: { Service: "lambda.amazonaws.com" }, Condition: { StringEquals: { "aws:SourceAccount": "111122223333" } } })] } });
  });
});

describe("ADOT", () => {
  const t = lambdas({ adotLayerArn: ADOT, adotSamplingRatio: 0.25 });

  it("adds the layer, the wrapper and active tracing to both functions", () => {
    for (const name of ["shield-request-pipeline", "shield-response-pii-scrubber"]) {
      const f = fn(t, name);
      expect(f["Layers"]).toEqual([ADOT]);
      expect(f["TracingConfig"]).toEqual({ Mode: "Active" });
      expect(f["Environment"]["Variables"]).toMatchObject({
        AWS_LAMBDA_EXEC_WRAPPER: "/opt/otel-instrument", OTEL_SERVICE_NAME: name, OTEL_PROPAGATORS: "tracecontext,baggage,xray",
        OTEL_TRACES_SAMPLER: "parentbased_traceidratio", OTEL_TRACES_SAMPLER_ARG: "0.25", OTEL_METRICS_EXPORTER: "none", OTEL_LOGS_EXPORTER: "none",
      });
    }
  });

  it("does not set OTEL_TRACES_EXPORTER, because `xray` is not a valid exporter and the layer has its own", () => {
    expect(Object.keys(fn(t, "shield-request-pipeline")["Environment"]["Variables"])).not.toContain("OTEL_TRACES_EXPORTER");
  });

  it("lets the roles send traces, and only then", () => {
    expect(JSON.stringify(t.toJSON())).toContain("xray:PutTraceSegments");
    expect(JSON.stringify(lambdas().toJSON())).not.toContain("xray:");
  });
});

describe("input checks (the Terraform validations)", () => {
  it.each([
    [{ adotLayerArn: "arn:aws:lambda:us-east-1:901920570463:layer:aws-otel-python-arm64-ver-1-25-0" }, /layer version ARN/],
    [{ adotLayerArn: "not-an-arn" }, /layer version ARN/],
    [{ adotSamplingRatio: 1.5 }, /adotSamplingRatio/],
    [{ adotSamplingRatio: -0.1 }, /adotSamplingRatio/],
    [{ logRetentionDays: 31 }, /logRetentionDays/],
    [{ requestInterceptorTimeoutSeconds: 2 }, /timeout/],
    [{ responseInterceptorTimeoutSeconds: 61 }, /timeout/],
    [{ memorySizeMb: 64 }, /memorySizeMb/],
    [{ architecture: "x86_64" as const }, /built for arm64/],
    [{ packageDir: PACKAGE_X86 }, /built for x86_64/],
  ] as Array<[Partial<LambdasProps>, RegExp]>)("rejects %j", (extra, message) => {
    expect(() => lambdas(extra)).toThrow(message);
  });
});

describe("the whole stack", () => {
  const shield = (settings: object): Template => Template.fromStack(new ShieldStack(new App(), "s", { config: loadConfig(settings), env }));

  it("gives the Gateways the ARNs of the functions it creates, with ADOT when asked", () => {
    const t = shield({ createLambdas: true, lambdaPackageDir: PACKAGE, adotLayerArn: ADOT });
    t.resourceCountIs("AWS::Lambda::Function", 3); // the two interceptors and the tenant claim trigger
    const gateways = Object.values(t.findResources("AWS::BedrockAgentCore::Gateway")) as Resource[];
    expect(gateways).toHaveLength(2);
    for (const g of gateways) expect(JSON.stringify(g.Properties.InterceptorConfigurations)).toMatch(/Function-request|Function-response|Fn::GetAtt/);
    expect(JSON.stringify(t.toJSON())).toContain("/opt/otel-instrument");
  });

  it("attaches the tenant claim trigger to the user pool, lets only that pool invoke it, and keeps the tenant read-only for users", () => {
    const t = shield({ createLambdas: true, lambdaPackageDir: PACKAGE, adotLayerArn: ADOT });
    const pool = (Object.values(t.findResources("AWS::Cognito::UserPool")) as Resource[])[0]!.Properties;
    expect(pool["UserPoolTier"]).toBe("ESSENTIALS");
    expect(pool["LambdaConfig"]["PreTokenGenerationConfig"]["LambdaVersion"]).toBe("V2_0");
    expect(JSON.stringify(pool["LambdaConfig"])).toContain("TenantClaim");
    expect(pool["Schema"]).toEqual([expect.objectContaining({ Name: "tenant_id", AttributeDataType: "String", Mutable: true })]);
    const client = (Object.values(t.findResources("AWS::Cognito::UserPoolClient")) as Resource[])[0]!.Properties;
    expect(client["WriteAttributes"]).toEqual(["email", "name"]);
    const permission = (Object.values(t.findResources("AWS::Lambda::Permission")) as Resource[]).find((r) => r.Properties["Principal"] === "cognito-idp.amazonaws.com")!.Properties;
    expect(permission["Action"]).toBe("lambda:InvokeFunction");
    expect(permission["SourceArn"]["Fn::GetAtt"][0]).toMatch(/UserPool/);
    expect(permission["SourceArn"]["Fn::GetAtt"][1]).toBe("Arn");
    const trigger = fn(t, "shield-tenant-claim");
    expect(trigger["Timeout"]).toBe(5);
    expect(JSON.stringify(trigger)).not.toContain("otel-instrument"); // no ADOT: Cognito waits 5 seconds
  });

  it("leaves the user pool without a trigger when the stack does not create the Lambdas", () => {
    const t = shield({});
    const pool = (Object.values(t.findResources("AWS::Cognito::UserPool")) as Resource[])[0]!.Properties;
    expect(pool["LambdaConfig"]).toBeUndefined();
  });

  it("names the Gateway the same way the function looks it up", () => {
    const t = shield({ createLambdas: true, lambdaPackageDir: PACKAGE });
    t.hasResourceProperties("AWS::BedrockAgentCore::Gateway", { Name: "shield-mcp" });
    expect(fn(t, "shield-request-pipeline")["Environment"]["Variables"]["GATEWAY_NAME"]).toBe("shield-mcp");
  });

  it("creates no function and keeps the configured ARNs by default", () => {
    const t = shield({});
    t.resourceCountIs("AWS::Lambda::Function", 0);
    expect(JSON.stringify(t.toJSON())).toContain("shield-request-pipeline");
  });
});
