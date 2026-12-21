// One Lambda function with its log group, its role and the optional ADOT tracing layer. The constructs mcp-tools,
// hitl and registry-publisher use it, so the function settings (Python 3.12, JSON logs, encrypted environment,
// least-privilege role, ADOT) are the same everywhere. Mirrors infra/terraform/modules/lambda-function.
// docs/ADOT_LAMBDA.md describes the layer.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Duration, RemovalPolicy, Stack, aws_iam as iam, aws_kms as kms, aws_lambda as lambda, aws_logs as logs } from "aws-cdk-lib";
import { Construct } from "constructs";

export const ADOT_LAYER = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:layer:[A-Za-z0-9_-]+:[0-9]+$/;
export const LOG_RETENTION = [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653];

export interface Build {
  readonly architecture: string;
  readonly functions: Record<string, { handler: string; file: string }>;
}

/** Read manifest.json of scripts/build_lambdas.py and check that it was built for this architecture. */
export function readBuild(packageDir: string, architecture: string): Build {
  const build = JSON.parse(readFileSync(join(packageDir, "manifest.json"), "utf-8")) as Build;
  if (build.architecture !== architecture) {
    throw new Error(`The packages were built for ${build.architecture} but architecture is ${architecture}. Run scripts/build_lambdas.py --arch ${architecture}.`);
  }
  return build;
}

/** The settings every function of this stack shares, as the stack-level inputs of a construct. */
export interface FunctionSettings {
  readonly architecture?: "arm64" | "x86_64";
  readonly memorySizeMb?: number;
  readonly logRetentionDays?: number;
  /** ARN of the ADOT Lambda layer for Python (this Region and architecture). Undefined leaves tracing off. */
  readonly adotLayerArn?: string;
  /** Share of requests to trace when ADOT is on (0 to 1). */
  readonly adotSamplingRatio?: number;
  /** false only in a sandbox: the tables of the construct lose deletion protection and the log group is deleted with the stack. */
  readonly deletionProtection?: boolean;
}

export interface LambdaFunctionProps extends FunctionSettings {
  readonly name: string;
  readonly description?: string;
  /** Zip written by scripts/build_lambdas.py. */
  readonly packageFile: string;
  readonly handler: string;
  readonly kmsKeyArn: string;
  /** Settings only, never a secret. */
  readonly environment?: Readonly<Record<string, string>>;
  /** Inline policy documents of the role by name. */
  readonly rolePolicies?: Readonly<Record<string, object>>;
  readonly timeoutSeconds?: number;
}

export function checkFunctionSettings(s: FunctionSettings): void {
  const architecture = s.architecture ?? "arm64";
  if (!["arm64", "x86_64"].includes(architecture)) throw new Error("architecture must be arm64 or x86_64.");
  if (!LOG_RETENTION.includes(s.logRetentionDays ?? 30)) throw new Error("logRetentionDays must be a value that CloudWatch Logs accepts.");
  const memory = s.memorySizeMb ?? 512;
  if (memory < 128 || memory > 3008) throw new Error("memorySizeMb must be from 128 to 3008.");
  if (s.adotLayerArn !== undefined && !ADOT_LAYER.test(s.adotLayerArn)) throw new Error("adotLayerArn must be a Lambda layer version ARN (with the version number).");
  const ratio = s.adotSamplingRatio ?? 1;
  if (ratio < 0 || ratio > 1) throw new Error("adotSamplingRatio must be from 0 to 1.");
}

export class LambdaFunction extends Construct {
  readonly function: lambda.Function;
  readonly role: iam.CfnRole;
  readonly adot: boolean;

  constructor(scope: Construct, id: string, props: LambdaFunctionProps) {
    super(scope, id);
    const { account, region, partition } = Stack.of(this);
    const timeout = props.timeoutSeconds ?? 15;
    if (timeout < 3 || timeout > 900) throw new Error("The timeout must be from 3 to 900 seconds.");
    checkFunctionSettings(props);
    const architecture = props.architecture ?? "arm64";
    const ratio = props.adotSamplingRatio ?? 1;
    this.adot = props.adotLayerArn !== undefined;
    const dataKey = kms.Key.fromKeyArn(this, "DataKey", props.kmsKeyArn);

    const logGroup = new logs.LogGroup(this, "LogGroup", {
      logGroupName: `/aws/lambda/${props.name}`,
      retention: (props.logRetentionDays ?? 30) as logs.RetentionDays,
      encryptionKey: dataKey,
      // Terraform deletes the log group on destroy. CDK keeps it by default; the sandbox deletes it too.
      removalPolicy: props.deletionProtection === false ? RemovalPolicy.DESTROY : RemovalPolicy.RETAIN,
    });

    this.role = new iam.CfnRole(this, "Role", {
      roleName: props.name,
      assumeRolePolicyDocument: {
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Principal: { Service: "lambda.amazonaws.com" }, Action: "sts:AssumeRole", Condition: { StringEquals: { "aws:SourceAccount": account } } }],
      },
      policies: [
        {
          policyName: "base",
          policyDocument: {
            Version: "2012-10-17",
            Statement: [
              // With a customer managed key on the environment variables, the function decrypts them with its own role at start.
              { Sid: "DecryptEnvironment", Effect: "Allow", Action: "kms:Decrypt", Resource: props.kmsKeyArn, Condition: { StringEquals: { "kms:ViaService": `lambda.${region}.amazonaws.com` } } },
              { Sid: "WriteOwnLogs", Effect: "Allow", Action: ["logs:CreateLogStream", "logs:PutLogEvents"], Resource: `arn:${partition}:logs:${region}:${account}:log-group:/aws/lambda/${props.name}:*` },
              // X-Ray has no resource-level permissions for these actions (docs/adr/0001-wildcard-resources.md).
              ...(this.adot ? [{ Sid: "SendTraces", Effect: "Allow", Action: ["xray:PutTraceSegments", "xray:PutTelemetryRecords"], Resource: "*" }] : []),
            ],
          },
        },
        ...Object.entries(props.rolePolicies ?? {}).map(([policyName, policyDocument]) => ({ policyName, policyDocument })),
      ],
    });

    // Wrapper, propagators, a parent-based sampler, no metric or log export. `xray` is not a valid
    // OTEL_TRACES_EXPORTER: the layer's collector sends the traces to X-Ray.
    const otel: Record<string, string> = this.adot
      ? {
          AWS_LAMBDA_EXEC_WRAPPER: "/opt/otel-instrument",
          OTEL_SERVICE_NAME: props.name,
          OTEL_PROPAGATORS: "tracecontext,baggage,xray",
          OTEL_TRACES_SAMPLER: "parentbased_traceidratio",
          OTEL_TRACES_SAMPLER_ARG: String(ratio),
          OTEL_METRICS_EXPORTER: "none",
          OTEL_LOGS_EXPORTER: "none",
        }
      : {};

    this.function = new lambda.Function(this, "Function", {
      functionName: props.name,
      description: props.description,
      role: iam.Role.fromRoleArn(this, "ImportedRole", this.role.attrArn, { mutable: false }),
      runtime: lambda.Runtime.PYTHON_3_12,
      architecture: architecture === "arm64" ? lambda.Architecture.ARM_64 : lambda.Architecture.X86_64,
      handler: props.handler,
      code: lambda.Code.fromAsset(props.packageFile),
      timeout: Duration.seconds(timeout),
      memorySize: props.memorySizeMb ?? 512,
      layers: props.adotLayerArn ? [lambda.LayerVersion.fromLayerVersionArn(this, "AdotLayer", props.adotLayerArn)] : [],
      environmentEncryption: dataKey,
      tracing: this.adot ? lambda.Tracing.ACTIVE : lambda.Tracing.PASS_THROUGH,
      loggingFormat: lambda.LoggingFormat.JSON,
      logGroup,
      environment: { ...props.environment, ...otel },
    });
    this.function.node.addDependency(this.role);
  }
}
