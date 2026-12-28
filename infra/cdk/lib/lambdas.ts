// The two Gateway interceptors as Lambda functions, with the data they need and optional ADOT tracing. Mirrors
// infra/terraform/modules/lambdas.
//
// - request-pipeline: the one REQUEST interceptor. It runs the schema pin guard, then the memory poisoning guard.
// - response-pii-scrubber: the RESPONSE interceptor.
// - tenant-claim: the Cognito pre token generation trigger that puts the tenant_id claim into the access token.
//
// The code comes from scripts/build_lambdas.py (dist/lambdas/). The functions take their settings from environment
// variables only; no secret is involved. The log group, the role and the ADOT layer come from lambda-function.ts, the
// same helper the other functions use. See docs/ADOT_LAMBDA.md for the tracing layer and how to measure its cost.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Stack, aws_dynamodb as dynamodb, aws_lambda as lambda, aws_ssm as ssm } from "aws-cdk-lib";
import { Construct } from "constructs";
import { type FunctionSettings, LambdaFunction, readBuild } from "./lambda-function.js";

export interface LambdasProps extends FunctionSettings {
  readonly namePrefix: string;
  /** Directory written by scripts/build_lambdas.py: the function zips, pins.json and manifest.json. */
  readonly packageDir: string;
  readonly kmsKeyArn: string;
  readonly alertTopicArn: string;
  readonly alertTopicKmsKeyArn?: string;
  /** Name of the MCP Gateway. The request interceptor finds the Gateway by name, because it must exist first. */
  readonly gatewayName: string;
  readonly requestInterceptorTimeoutSeconds?: number;
  readonly responseInterceptorTimeoutSeconds?: number;
  readonly embeddingModelId?: string;
}

export class Lambdas extends Construct {
  readonly requestInterceptor: lambda.Function;
  readonly responseInterceptor: lambda.Function;
  /** Cognito pre token generation trigger that adds the tenant_id claim. */
  readonly tenantClaim: lambda.Function;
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
    const requestTimeout = props.requestInterceptorTimeoutSeconds ?? 15;
    const responseTimeout = props.responseInterceptorTimeoutSeconds ?? 10;

    // ---- input checks (the Terraform variable validations) -------------------------------------------
    // architecture, retention, memory and the ADOT settings are checked by LambdaFunction for each function.
    for (const t of [requestTimeout, responseTimeout]) if (t < 3 || t > 60) throw new Error("The timeout must be from 3 to 60 seconds.");

    const build = readBuild(props.packageDir, architecture);
    const entry = (key: string): { handler: string; file: string } => {
      const found = build.functions[key];
      if (!found) throw new Error(`manifest.json has no function ${key}.`);
      return found;
    };
    const pins = readFileSync(join(props.packageDir, "pins.json"), "utf-8");
    this.adot = props.adotLayerArn !== undefined;

    const names = { request: `${prefix}-request-pipeline`, response: `${prefix}-response-pii-scrubber` };
    // Same name as the bucket that gateway-policy creates, so the interceptor does not depend on that construct.
    const toolSchemaBucket = `${prefix}-tool-schemas-${account}-${region}`;

    // ---- data the guards use -------------------------------------------------------------------------
    // Per-actor baseline embedding. The key is <tenantId>#<actorId>.
    this.baselineTable = new dynamodb.CfnTable(this, "Baseline", {
      tableName: `${prefix}-memory-baseline`,
      billingMode: "PAY_PER_REQUEST",
      keySchema: [{ attributeName: "pk", keyType: "HASH" }],
      attributeDefinitions: [{ attributeName: "pk", attributeType: "S" }],
      sseSpecification: { sseEnabled: true, sseType: "KMS", kmsMasterKeyId: props.kmsKeyArn },
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      deletionProtectionEnabled: props.deletionProtection !== false,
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

    // ---- functions -----------------------------------------------------------------------------------
    const requestEntry = entry("request-pipeline");
    const responseEntry = entry("response-pii-scrubber");
    const request = new LambdaFunction(this, "Request", {
      ...props,
      name: names.request,
      description: "Gateway REQUEST interceptor: schema pin guard, then memory poisoning guard.",
      packageFile: join(props.packageDir, requestEntry.file),
      handler: requestEntry.handler,
      timeoutSeconds: requestTimeout,
      environment: {
        GATEWAY_NAME: props.gatewayName,
        PIN_STORE: "ssm",
        PIN_SSM_PARAMETER: `/${prefix}/pins/mcp-tools`,
        TOOL_SCHEMA_BUCKETS: toolSchemaBucket,
        ALERT_TOPIC_ARN: props.alertTopicArn,
        BASELINE_TABLE: `${prefix}-memory-baseline`,
        RATE_TABLE: `${prefix}-memory-write-rate`,
      },
      rolePolicies: {
        "request-pipeline": {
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
    });
    const response = new LambdaFunction(this, "Response", {
      ...props,
      name: names.response,
      description: "Gateway RESPONSE interceptor: redacts secrets and personal data in tool responses.",
      packageFile: join(props.packageDir, responseEntry.file),
      handler: responseEntry.handler,
      timeoutSeconds: responseTimeout,
      environment: { SHIELD_LAMBDA: "response-pii-scrubber" },
    });
    // Cognito pre token generation trigger: puts custom:tenant_id into the access token as tenant_id, the claim the
    // interceptors and the Cedar tenant rules read. Cognito waits 5 seconds for it, so it has no dependencies and no ADOT.
    const tenantEntry = entry("tenant-claim");
    const tenantClaim = new LambdaFunction(this, "TenantClaim", {
      ...props,
      adotLayerArn: undefined,
      name: `${prefix}-tenant-claim`,
      description: "Cognito pre token generation trigger: the tenant_id claim from custom:tenant_id.",
      packageFile: join(props.packageDir, tenantEntry.file),
      handler: tenantEntry.handler,
      timeoutSeconds: 5,
      memorySizeMb: 256,
      environment: { SHIELD_LAMBDA: "tenant-claim" },
    });
    this.requestInterceptor = request.function;
    this.responseInterceptor = response.function;
    this.tenantClaim = tenantClaim.function;
  }
}
