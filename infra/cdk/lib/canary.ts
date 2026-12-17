// Gateway canary (docs/CANARY.md): a CloudWatch Synthetics canary that sends one request to the MCP Gateway every few
// minutes with no credentials. A healthy, fail-closed Gateway answers 401 or 403 quickly; the run fails if it answers
// 2xx (an anonymous caller was accepted), anything else, or too slowly. An alarm watches the success percentage, and a
// silent canary counts as failing. Code: tools/canary. Mirrors infra/terraform/modules/canary.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Stack, Token, aws_cloudwatch as cloudwatch, aws_iam as iam, aws_s3 as s3, aws_synthetics as synthetics } from "aws-cdk-lib";
import { Construct } from "constructs";

export const CANARY_SCRIPT = resolve(__dirname, "..", "..", "..", "tools", "canary", "src", "gateway_canary.py");
export const CANARY_RUNTIME = "syn-python-selenium-14.0";
export const CANARY_HANDLER = "gateway_canary.handler";
const GATEWAY_URL = /^https:\/\/[a-z0-9][a-z0-9-]{0,62}\.gateway\.bedrock-agentcore\.[a-z0-9-]{1,32}\.amazonaws\.com(\/[A-Za-z0-9/_-]*)?$/;

export interface CanaryProps {
  readonly namePrefix: string;
  /** URL of the MCP Gateway to probe. The canary refuses any other host. */
  readonly gatewayUrl: string;
  /** SNS topic that the alarm notifies. Its policy must allow alarms named `<prefix>-*`. */
  readonly alarmTopicArn: string;
  readonly kmsKeyArn: string;
  readonly scheduleMinutes?: number;
  readonly latencyMs?: number;
  readonly successThresholdPct?: number;
  readonly timeoutSeconds?: number;
  readonly memorySizeMb?: number;
  readonly artifactRetentionDays?: number;
  /** Override for tests. */
  readonly scriptFile?: string;
}

export class Canary extends Construct {
  readonly canary: synthetics.CfnCanary;
  readonly bucket: s3.CfnBucket;
  readonly role: iam.CfnRole;
  readonly alarm: cloudwatch.CfnAlarm;
  readonly dashboard: cloudwatch.CfnDashboard;

  constructor(scope: Construct, id: string, props: CanaryProps) {
    super(scope, id);
    const { account, region, partition } = Stack.of(this);
    const prefix = props.namePrefix;
    const canaryName = `${prefix}-gw-canary`;
    if (canaryName.length > 21) throw new Error("namePrefix must be at most 10 characters: a canary name is limited to 21.");
    if (!Token.isUnresolved(props.gatewayUrl) && !GATEWAY_URL.test(props.gatewayUrl)) throw new Error("gatewayUrl must be an https AgentCore Gateway URL.");
    const minutes = props.scheduleMinutes ?? 5;
    if (!Number.isInteger(minutes) || minutes < 1 || minutes > 60) throw new Error("scheduleMinutes must be a whole number from 1 to 60.");
    const latency = props.latencyMs ?? 2000;
    if (latency < 100 || latency > 30000) throw new Error("latencyMs must be from 100 to 30000.");
    const threshold = props.successThresholdPct ?? 90;
    if (threshold <= 0 || threshold > 100) throw new Error("successThresholdPct must be above 0 and at most 100.");
    const timeout = props.timeoutSeconds ?? 60;
    if (timeout < 3 || timeout > 840) throw new Error("timeoutSeconds must be from 3 to 840.");
    const memory = props.memorySizeMb ?? 1024;
    if (memory % 64 !== 0 || memory > 3008) throw new Error("memorySizeMb must be a multiple of 64, at most 3008.");
    const retention = props.artifactRetentionDays ?? 30;
    if (retention < 1) throw new Error("artifactRetentionDays must be at least 1.");
    const period = minutes * 60;

    // ---- run artifacts -------------------------------------------------------------------------------------------
    const bucketName = `${prefix}-canary-${account}-${region}`;
    this.bucket = new s3.CfnBucket(this, "Artifacts", {
      bucketName,
      ownershipControls: { rules: [{ objectOwnership: "BucketOwnerEnforced" }] },
      publicAccessBlockConfiguration: { blockPublicAcls: true, blockPublicPolicy: true, ignorePublicAcls: true, restrictPublicBuckets: true },
      bucketEncryption: {
        serverSideEncryptionConfiguration: [{ bucketKeyEnabled: true, serverSideEncryptionByDefault: { sseAlgorithm: "aws:kms", kmsMasterKeyId: props.kmsKeyArn } }],
      },
      lifecycleConfiguration: {
        rules: [{ id: "expire-artifacts", status: "Enabled", expirationInDays: retention, abortIncompleteMultipartUpload: { daysAfterInitiation: 7 } }],
      },
    });
    const bucketArn = `arn:${partition}:s3:::${bucketName}`;
    const bucketPolicy = new s3.CfnBucketPolicy(this, "ArtifactsPolicy", {
      bucket: this.bucket.ref,
      policyDocument: {
        Version: "2012-10-17",
        Statement: [{
          Sid: "DenyInsecureTransport", Effect: "Deny", Principal: "*", Action: "s3:*", Resource: [bucketArn, `${bucketArn}/*`],
          Condition: { Bool: { "aws:SecureTransport": "false" } },
        }],
      },
    });

    // ---- the role ------------------------------------------------------------------------------------------------
    const logGroup = `arn:${partition}:logs:${region}:${account}:log-group:/aws/lambda/cwsyn-${canaryName}-*`;
    this.role = new iam.CfnRole(this, "Role", {
      roleName: `${prefix}-canary`,
      assumeRolePolicyDocument: {
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole", Condition: { StringEquals: { "aws:SourceAccount": account } } }],
      },
      policies: [{
        policyName: "canary",
        policyDocument: {
          Version: "2012-10-17",
          Statement: [
            { Sid: "WriteArtifacts", Effect: "Allow", Action: ["s3:PutObject"], Resource: `${bucketArn}/*` },
            { Sid: "FindTheBucket", Effect: "Allow", Action: ["s3:GetBucketLocation"], Resource: bucketArn },
            { Sid: "WriteLogs", Effect: "Allow", Action: ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], Resource: [logGroup, `${logGroup}:*`] },
            // PutMetricData has no resource-level permissions. The condition limits it to the Synthetics namespace.
            { Sid: "PublishCanaryMetrics", Effect: "Allow", Action: ["cloudwatch:PutMetricData"], Resource: "*", Condition: { StringEquals: { "cloudwatch:namespace": "CloudWatchSynthetics" } } },
            {
              Sid: "UseArtifactKey", Effect: "Allow", Action: ["kms:GenerateDataKey", "kms:Decrypt"], Resource: props.kmsKeyArn,
              Condition: { StringEquals: { "kms:ViaService": `s3.${region}.amazonaws.com` } },
            },
          ],
        },
      }],
    });

    // ---- the canary ----------------------------------------------------------------------------------------------
    // The same file as the zip of the Terraform module (scripts/build_canary.py), with the same line endings.
    const script = readFileSync(props.scriptFile ?? CANARY_SCRIPT, "utf-8").replace(/\r\n/g, "\n");
    this.canary = new synthetics.CfnCanary(this, "Canary", {
      name: canaryName,
      artifactS3Location: `s3://${bucketName}/`,
      executionRoleArn: this.role.attrArn,
      runtimeVersion: CANARY_RUNTIME,
      startCanaryAfterCreation: true,
      schedule: { expression: minutes === 1 ? "rate(1 minute)" : `rate(${minutes} minutes)` },
      code: { handler: CANARY_HANDLER, script },
      runConfig: {
        timeoutInSeconds: timeout,
        memoryInMb: memory,
        activeTracing: false,
        environmentVariables: { GATEWAY_URL: props.gatewayUrl, LATENCY_MS: String(latency) },
      },
      artifactConfig: { s3Encryption: { encryptionMode: "SSE_KMS", kmsKeyArn: props.kmsKeyArn } },
    });
    this.canary.addDependency(this.role);
    this.canary.addDependency(bucketPolicy);

    // ---- the alarm and the dashboard -----------------------------------------------------------------------------
    // A canary that stops running sends no data. Missing data counts as failing: silence is not a pass.
    this.alarm = new cloudwatch.CfnAlarm(this, "Failure", {
      alarmName: `${prefix}-canary-failure`,
      alarmDescription: `The Gateway canary ${canaryName} succeeded in less than ${threshold} percent of its runs, or stopped reporting. docs/RUNBOOK.md has the steps.`,
      namespace: "CloudWatchSynthetics",
      metricName: "SuccessPercent",
      dimensions: [{ name: "CanaryName", value: canaryName }],
      statistic: "Average",
      period,
      evaluationPeriods: 2,
      datapointsToAlarm: 2,
      comparisonOperator: "LessThanThreshold",
      threshold,
      treatMissingData: "breaching",
      alarmActions: [props.alarmTopicArn],
      okActions: [props.alarmTopicArn],
    });

    const metric = (title: string, name: string, stat: string, x: number, y: number, extra: object = {}): object => ({
      type: "metric", x, y, width: 12, height: 6,
      properties: { title, region, view: "timeSeries", stat, period, metrics: [["CloudWatchSynthetics", name, "CanaryName", canaryName]], ...extra },
    });
    this.dashboard = new cloudwatch.CfnDashboard(this, "Dashboard", {
      dashboardName: `${prefix}-canary`,
      dashboardBody: JSON.stringify({
        widgets: [
          metric("Success of the runs (%)", "SuccessPercent", "Average", 0, 0, { yAxis: { left: { min: 0, max: 100 } }, annotations: { horizontal: [{ label: "Alarm threshold", value: threshold }] } }),
          metric("Run duration (ms, includes the start-up of the run)", "Duration", "Average", 12, 0),
          metric("Failed runs", "Failed", "Sum", 0, 6),
          { type: "alarm", x: 12, y: 6, width: 12, height: 6, properties: { title: "Alarm", alarms: [`arn:${partition}:cloudwatch:${region}:${account}:alarm:${prefix}-canary-failure`] } },
        ],
      }),
    });
  }
}
