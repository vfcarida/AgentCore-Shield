// GDPR Article 17 erasure of one person (docs/GDPR_ERASURE.md). One Lambda, invoked with IAM only (there is no public
// endpoint), and the table that audits every request. Code: tools/gdpr-erasure. Mirrors infra/terraform/modules/gdpr-erasure.
//
// The function deletes Memory events and records, the memory guard's baseline and write-rate items, and replaces the
// person's identifier in approvals. It cannot touch anything else: the role names each table and the one Memory.
import { join } from "node:path";
import { Stack, aws_dynamodb as dynamodb } from "aws-cdk-lib";
import { Construct } from "constructs";
import { type FunctionSettings, LambdaFunction, readBuild } from "./lambda-function.js";

export const APPROVALS_MODES = ["anonymize", "keep"] as const;

export interface GdprErasureProps extends FunctionSettings {
  readonly namePrefix: string;
  readonly packageDir: string;
  readonly kmsKeyArn: string;
  /** ID and ARN of the AgentCore Memory to erase from. */
  readonly memoryId: string;
  readonly memoryArn: string;
  /** The memory guard's tables (the Lambdas construct). */
  readonly baselineTableName: string;
  readonly baselineTableArn: string;
  readonly rateTableName: string;
  readonly rateTableArn: string;
  /** The approvals table of the human approval workflow. Both or neither. */
  readonly approvalsTableName?: string;
  readonly approvalsTableArn?: string;
  /** anonymize replaces the person's identifier in approval records with a one-way marker and keeps the records. keep leaves them. */
  readonly approvalsMode?: (typeof APPROVALS_MODES)[number];
  /** The memory namespace template of the memory guard (NAMESPACE_TEMPLATE). */
  readonly namespaceTemplate?: string;
  /** A person with a long history needs time: every event is one call. */
  readonly timeoutSeconds?: number;
}

export class GdprErasure extends Construct {
  readonly auditTable: dynamodb.CfnTable;
  readonly erase: LambdaFunction;
  /** IAM policy document that lets a role start an erasure request and nothing else. */
  readonly invokePolicy: object;

  constructor(scope: Construct, id: string, props: GdprErasureProps) {
    super(scope, id);
    const { region } = Stack.of(this);
    const prefix = props.namePrefix;
    const mode = props.approvalsMode ?? "anonymize";
    if (!APPROVALS_MODES.includes(mode)) throw new Error("approvalsMode must be anonymize or keep.");
    const template = props.namespaceTemplate ?? "/tenants/{tenantId}/actors/{actorId}/";
    if (!template.startsWith("/") || !template.endsWith("/")) throw new Error("namespaceTemplate must start and end with a slash.");
    if ((props.approvalsTableArn === undefined) !== (props.approvalsTableName === undefined)) {
      throw new Error("Set approvalsTableName and approvalsTableArn together, or leave both unset.");
    }
    const withApprovals = props.approvalsTableArn !== undefined;
    const architecture = props.architecture ?? "arm64";
    const build = readBuild(props.packageDir, architecture);
    const entry = build.functions["gdpr-erasure"];
    if (!entry) throw new Error("manifest.json has no function gdpr-erasure.");

    // The record of every request. It holds a hash of the person's identifier, counts and times, never the identifier.
    // It is kept: it is how you show that a request was met, and how a restore from backup knows what to erase again.
    this.auditTable = new dynamodb.CfnTable(this, "Audit", {
      tableName: `${prefix}-erasure-audit`,
      billingMode: "PAY_PER_REQUEST",
      keySchema: [{ attributeName: "requestId", keyType: "HASH" }],
      attributeDefinitions: [{ attributeName: "requestId", attributeType: "S" }],
      sseSpecification: { sseEnabled: true, sseType: "KMS", kmsMasterKeyId: props.kmsKeyArn },
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      deletionProtectionEnabled: props.deletionProtection !== false,
    });

    this.erase = new LambdaFunction(this, "Erase", {
      ...props,
      name: `${prefix}-gdpr-erasure`,
      description: "Erases one person's data from Memory, the memory guard tables and the approvals, and audits the request. Invoked with IAM only.",
      packageFile: join(props.packageDir, entry.file),
      handler: entry.handler,
      timeoutSeconds: props.timeoutSeconds ?? 300,
      environment: {
        MEMORY_ID: props.memoryId,
        BASELINE_TABLE: props.baselineTableName,
        RATE_TABLE: props.rateTableName,
        AUDIT_TABLE: `${prefix}-erasure-audit`,
        APPROVALS_MODE: mode,
        NAMESPACE_TEMPLATE: template,
        ...(withApprovals ? { APPROVALS_TABLE: props.approvalsTableName as string } : {}),
      },
      rolePolicies: {
        erase: {
          Version: "2012-10-17",
          Statement: [
            { Sid: "Baseline", Effect: "Allow", Action: ["dynamodb:DeleteItem", "dynamodb:GetItem"], Resource: props.baselineTableArn },
            { Sid: "WriteRate", Effect: "Allow", Action: ["dynamodb:Query", "dynamodb:BatchWriteItem", "dynamodb:DeleteItem"], Resource: props.rateTableArn },
            { Sid: "Audit", Effect: "Allow", Action: ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"], Resource: this.auditTable.attrArn },
            ...(withApprovals ? [{ Sid: "Approvals", Effect: "Allow", Action: ["dynamodb:Scan", "dynamodb:UpdateItem"], Resource: props.approvalsTableArn }] : []),
            {
              Sid: "Memory", Effect: "Allow",
              Action: [
                "bedrock-agentcore:ListSessions",
                "bedrock-agentcore:ListEvents",
                "bedrock-agentcore:DeleteEvent",
                "bedrock-agentcore:ListMemoryRecords",
                "bedrock-agentcore:BatchDeleteMemoryRecords",
              ],
              Resource: props.memoryArn,
            },
            {
              Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Resource: props.kmsKeyArn,
              Condition: { StringEquals: { "kms:ViaService": `dynamodb.${region}.amazonaws.com` } },
            },
          ],
        },
      },
    });

    // What an operator role needs to start a request, and nothing else.
    this.invokePolicy = {
      Version: "2012-10-17",
      Statement: [{ Sid: "StartErasure", Effect: "Allow", Action: ["lambda:InvokeFunction"], Resource: this.erase.function.functionArn }],
    };
  }
}
