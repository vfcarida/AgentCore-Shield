// The two Gateway interceptors as Lambda functions, with the data they need and optional ADOT tracing. Mirrors
// infra/terraform/modules/lambdas.
//
// - request-pipeline: the one REQUEST interceptor. It runs the schema pin guard, then the memory poisoning guard.
// - response-pii-scrubber: the RESPONSE interceptor.
//
// The code comes from scripts/build_lambdas.py (dist/lambdas/). The functions take their settings from environment
// variables only; no secret is involved. See docs/ADOT_LAMBDA.md for the tracing layer and how to measure its cost.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Duration,
  Stack,
  aws_dynamodb as dynamodb,
  aws_iam as iam,
  aws_kms as kms,
  aws_lambda as lambda,
  aws_logs as logs,
  aws_ssm as ssm,
} from "aws-cdk-lib";
import { Construct } from "constructs";

const ADOT_LAYER = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:layer:[A-Za-z0-9_-]+:[0-9]+$/;
const LOG_RETENTION = [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653];

export interface LambdasProps {
  readonly namePrefix: string;
  /** Directory written by scripts/build_lambdas.py: the function zips, pins.json and manifest.json. */
  readonly packageDir: string;
  readonly kmsKeyArn: string;
  readonly alertTopicArn: string;
  readonly alertTopicKmsKeyArn?: string;
  /** Name of the MCP Gateway. The request interceptor finds the Gateway by name, because it must exist first. */
  readonly gatewayName: string;
  readonly architecture?: "arm64" | "x86_64";
  readonly logRetentionDays?: number;
  readonly requestInterceptorTimeoutSeconds?: number;
  readonly responseInterceptorTimeoutSeconds?: number;
  readonly memorySizeMb?: number;
  /** ARN of the ADOT Lambda layer for Python (this Region and architecture). Undefined leaves tracing off. */
  readonly adotLayerArn?: string;
  /** Share of requests to trace when ADOT is on (0 to 1). */
  readonly adotSamplingRatio?: number;
  readonly embeddingModelId?: string;
}

interface Build {
  architecture: string;
  functions: Record<string, { handler: string; file: string }>;
}

export class Lambdas extends Construct {
  readonly requestInterceptor: lambda.Function;
  readonly responseInterceptor: lambda.Function;
  readonly baselineTable: dynamodb.CfnTable;
  readonly rateTable: dynamodb.CfnTable;
  readonly pinsParameter: ssm.CfnParameter;
  readonly adot: boolean;

  constructor(scope: Construct, id: string, props: LambdasProps) {
    super(scope, id);
    const stack = Stack.of(this);
    const { account, region, partition } = stack;
    const prefix = props.namePrefix;
    const architecture = props.architecture ?? "arm64";
    const retention = props.logRetentionDays ?? 30;
    const requestTimeout = props.requestInterceptorTimeoutSeconds ?? 15;
    const responseTimeout = props.responseInterceptorTimeoutSeconds ?? 10;
    const memory = props.memorySizeMb ?? 512;
    const ratio = props.adotSamplingRatio ?? 1;

    // ---- input checks (the Terraform variable validations) -------------------------------------------
    if (!["arm64", "x86_64"].includes(architecture)) throw new Error("architecture must be arm64 or x86_64.");
    if (!LOG_RETENTION.includes(retention)) throw new Error("logRetentionDays must be a value that CloudWatch Logs accepts.");
    for (const t of [requestTimeout, responseTimeout]) if (t < 3 || t > 60) throw new Error("The timeout must be from 3 to 60 seconds.");
    if (memory < 128 || memory > 3008) throw new Error("memorySizeMb must be from 128 to 3008.");
    if (props.adotLayerArn !== undefined && !ADOT_LAYER.test(props.adotLayerArn)) throw new Error("adotLayerArn must be a Lambda layer version ARN (with the version number).");
    if (ratio < 0 || ratio > 1) throw new Error("adotSamplingRatio must be from 0 to 1.");

    const build = JSON.parse(readFileSync(join(props.packageDir, "manifest.json"), "utf-8")) as Build;
    if (build.architecture !== architecture) {
      throw new Error(`The packages were built for ${build.architecture} but architecture is ${architecture}. Run scripts/build_lambdas.py --arch ${architecture}.`);
    }
    const pins = readFileSync(join(props.packageDir, "pins.json"), "utf-8");
    this.adot = props.adotLayerArn !== undefined;

    const names = { request: `${prefix}-request-pipeline`, response: `${prefix}-response-pii-scrubber` };
    // Same name as the bucket that gateway-policy creates, so the interceptor does not depend on that construct.
    const toolSchemaBucket = `${prefix}-tool-schemas-${account}-${region}`;
    const dataKey = kms.Key.fromKeyArn(this, "DataKey", props.kmsKeyArn);

    // ---- data the guards use -------------------------------------------------------------------------
    // Per-actor baseline embedding. The key is <tenantId>#<actorId>.
    this.baselineTable = new dynamodb.CfnTable(this, "Baseline", {
      tableName: `${prefix}-memory-baseline`,
      billingMode: "PAY_PER_REQUEST",
      keySchema: [{ attributeName: "pk", keyType: "HASH" }],
      attributeDefinitions: [{ attributeName: "pk", attributeType: "S" }],
      sseSpecification: { sseEnabled: true, sseType: "KMS", kmsMasterKeyId: props.kmsKeyArn },
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      deletionProtectionEnabled: true,
    });
    // Sliding-window write counter: one short-lived item per write, expired by TTL.
    this.rateTable = new dynamodb.CfnTable(this, "Rate", {
      tableName: `${prefix}-memory-write-rate`,
      billingMode: "PAY_PER_REQUEST",
      keySchema: [{ attributeName: "pk", keyType: "HASH" }, { attributeName: "sk", keyType: "RANGE" }],
      attributeDefinitions: [{ attributeName: "pk", attributeType: "S" }, { attributeName: "sk", attributeType: "S" }],
      timeToLiveSpecification: { attributeName: "ttl", enabled: true },
      sseSpecification: { sseEnabled: true, sseType: "KMS", kmsMasterKeyId: props.kmsKeyArn },
    });
    // The tool definition fingerprints that the pin guard compares with the live Gateway targets.
    this.pinsParameter = new ssm.CfnParameter(this, "Pins", {
      name: `/${prefix}/pins/mcp-tools`,
      description: "Tool definition fingerprints for the schema pin guard.",
      type: "String",
      tier: pins.length > 4096 ? "Advanced" : "Standard",
      value: pins,
    });

    // ---- roles ---------------------------------------------------------------------------------------
    const trust = {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole", Condition: { StringEquals: { "aws:SourceAccount": account } } }],
    };
    const logArn = (name: string): string => `arn:${partition}:logs:${region}:${account}:log-group:/aws/lambda/${name}:*`;
    const base = (name: string): object[] => [
      { Sid: "WriteOwnLogs", Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: logArn(name) },
      // X-Ray has no resource-level permissions for these actions (docs/adr/0001-wildcard-resources.md).
      ...(this.adot ? [{ Sid: "SendTraces", Effect: "Allow", Action: ["xray:PutTraceSegments", "xray:PutTelemetryRecords"], Resource: "*" }] : []),
    ];
    const requestRole = new iam.CfnRole(this, "RequestRole", {
      roleName: names.request,
      assumeRolePolicyDocument: trust,
      policies: [
        { policyName: "base", policyDocument: { Version: "2012-10-17", Statement: base(names.request) } },
        {
          policyName: "request-pipeline",
          policyDocument: {
            Version: "2012-10-17",
            Statement: [
              { Sid: "ReadPins", Effect: "Allow", Action: "ssm:GetParameter", Resource: `arn:${partition}:ssm:${region}:${account}:parameter/${prefix}/pins/mcp-tools` },
              // Read the live Gateway targets. ListGateways has no resource-level permission.
              { Sid: "ListGateways", Effect: "Allow", Action: "bedrock-agentcore:ListGateways", Resource: "*" },
              { Sid: "ReadGatewayTargets", Effect: "Allow", Action: ["bedrock-agentcore:GetGateway", "bedrock-agentcore:ListGatewayTargets", "bedrock-agentcore:GetGatewayTarget"], Resource: `arn:${partition}:bedrock-agentcore:${region}:${account}:gateway/*` },
              { Sid: "ReadToolSchemas", Effect: "Allow", Action: "s3:GetObject", Resource: `arn:${partition}:s3:::${toolSchemaBucket}/tool-schemas/*` },
              { Sid: "Baseline", Effect: "Allow", Action: ["dynamodb:GetItem", "dynamodb:PutItem"], Resource: this.baselineTable.attrArn },
              { Sid: "WriteRate", Effect: "Allow", Action: ["dynamodb:PutItem", "dynamodb:Query"], Resource: this.rateTable.attrArn },
              { Sid: "Embed", Effect: "Allow", Action: "bedrock:InvokeModel", Resource: `arn:${partition}:bedrock:${region}::foundation-model/${props.embeddingModelId ?? "amazon.titan-embed-text-v2:0"}` },
              { Sid: "Alert", Effect: "Allow", Action: "sns:Publish", Resource: props.alertTopicArn },
              {
                Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
                Resource: [...new Set([props.kmsKeyArn, props.alertTopicKmsKeyArn ?? props.kmsKeyArn])],
                Condition: { StringEquals: { "kms:ViaService": [`dynamodb.${region}.amazonaws.com`, `s3.${region}.amazonaws.com`, `sns.${region}.amazonaws.com`] } },
              },
            ],
          },
        },
      ],
    });
    const responseRole = new iam.CfnRole(this, "ResponseRole", {
      roleName: names.response,
      assumeRolePolicyDocument: trust,
      policies: [{ policyName: "base", policyDocument: { Version: "2012-10-17", Statement: base(names.response) } }],
    });

    // ---- functions -----------------------------------------------------------------------------------
    const otel = (service: string): Record<string, string> =>
      this.adot
        ? {
            AWS_LAMBDA_EXEC_WRAPPER: "/opt/otel-instrument",
            OTEL_SERVICE_NAME: service,
            OTEL_PROPAGATORS: "tracecontext,baggage,xray",
            OTEL_TRACES_SAMPLER: "parentbased_traceidratio",
            OTEL_TRACES_SAMPLER_ARG: String(ratio),
            OTEL_METRICS_EXPORTER: "none",
            OTEL_LOGS_EXPORTER: "none",
          }
        : {};
    const fn = (key: "request" | "response", spec: string, description: string, role: iam.CfnRole, timeout: number, env: Record<string, string>): lambda.Function => {
      const name = names[key];
      const entry = build.functions[spec];
      if (!entry) throw new Error(`manifest.json has no function ${spec}.`);
      const logGroup = new logs.LogGroup(this, `LogGroup-${key}`, {
        logGroupName: `/aws/lambda/${name}`,
        retention: retention as logs.RetentionDays,
        encryptionKey: dataKey,
      });
      const created = new lambda.Function(this, `Function-${key}`, {
        functionName: name,
        description,
        role: iam.Role.fromRoleArn(this, `ImportedRole-${key}`, role.attrArn, { mutable: false }),
        runtime: lambda.Runtime.PYTHON_3_12,
        architecture: architecture === "arm64" ? lambda.Architecture.ARM_64 : lambda.Architecture.X86_64,
        handler: entry.handler,
        code: lambda.Code.fromAsset(join(props.packageDir, entry.file)),
        timeout: Duration.seconds(timeout),
        memorySize: memory,
        layers: props.adotLayerArn ? [lambda.LayerVersion.fromLayerVersionArn(this, `AdotLayer-${key}`, props.adotLayerArn)] : [],
        environmentEncryption: dataKey,
        tracing: this.adot ? lambda.Tracing.ACTIVE : lambda.Tracing.PASS_THROUGH,
        loggingFormat: lambda.LoggingFormat.JSON,
        logGroup,
        environment: env,
      });
      created.node.addDependency(role);
      return created;
    };
    this.requestInterceptor = fn("request", "request-pipeline", "Gateway REQUEST interceptor: schema pin guard, then memory poisoning guard.", requestRole, requestTimeout, {
      GATEWAY_NAME: props.gatewayName,
      PIN_STORE: "ssm",
      PIN_SSM_PARAMETER: `/${prefix}/pins/mcp-tools`,
      TOOL_SCHEMA_BUCKETS: toolSchemaBucket,
      ALERT_TOPIC_ARN: props.alertTopicArn,
      BASELINE_TABLE: `${prefix}-memory-baseline`,
      RATE_TABLE: `${prefix}-memory-write-rate`,
      ...otel(names.request),
    });
    this.responseInterceptor = fn("response", "response-pii-scrubber", "Gateway RESPONSE interceptor: redacts secrets and personal data in tool responses.", responseRole, responseTimeout,
      this.adot ? otel(names.response) : { SHIELD_LAMBDA: "response-pii-scrubber" });
  }
}
