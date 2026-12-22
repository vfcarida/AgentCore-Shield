// The MCP tool Lambda (tools/mcp-lambdas) and the five DynamoDB tables it serves. One function sits behind all the
// Gateway Lambda targets: the Gateway passes the qualified tool name in the client context. The approvals table
// (human approval tokens) belongs to the hitl construct, which passes it in. Mirrors infra/terraform/modules/mcp-tools.
//
// The data is synthetic (customers, orders, claims, public issues, a private repository). The tables are PAY_PER_REQUEST,
// encrypted with the project key and have point-in-time recovery; they have no deletion protection because they hold demo data.
import { join } from "node:path";
import { Stack, aws_dynamodb as dynamodb } from "aws-cdk-lib";
import { Construct } from "constructs";
import { type FunctionSettings, LambdaFunction, readBuild } from "./lambda-function.js";

/** Table name to partition key (tools/mcp-lambdas/seed.py TABLE_KEYS). */
export const TOOL_TABLES: Readonly<Record<string, string>> = {
  customers: "customerId",
  orders: "orderId",
  claims: "claimId",
  issues: "issueId",
  repo: "repoPath",
};

export interface McpToolsProps extends FunctionSettings {
  readonly namePrefix: string;
  readonly packageDir: string;
  readonly kmsKeyArn: string;
  /** Approvals table of the hitl construct. */
  readonly approvalsTableName: string;
  readonly approvalsTableArn: string;
  readonly timeoutSeconds?: number;
  /** Serve the adversarial tool outputs of the red-team fixtures. Only for a red-team stack. */
  readonly enableAdversarialFixtures?: boolean;
  /** Guardrail with the Automated Reasoning refund policy, for policy-auditor___check_claim_compliance. Undefined: the check answers 503. */
  readonly guardrailArn?: string;
  /** Pinned guardrail version. Needed when guardrailArn is set. */
  readonly guardrailVersion?: string;
  /** Cross-Region guardrail profile (for example us.guardrail.v1:0). ApplyGuardrail needs the permission on it in every destination Region. */
  readonly guardrailProfileId?: string;
  /** Versioned Automated Reasoning policy ARN of the guardrail. ApplyGuardrail needs bedrock:InvokeAutomatedReasoningPolicy on it. */
  readonly automatedReasoningPolicyVersionArn?: string;
}

export class McpTools extends Construct {
  readonly tables: ReadonlyMap<string, dynamodb.CfnTable>;
  readonly function: LambdaFunction;

  constructor(scope: Construct, id: string, props: McpToolsProps) {
    super(scope, id);
    const { region } = Stack.of(this);
    const prefix = props.namePrefix;
    const architecture = props.architecture ?? "arm64";
    const build = readBuild(props.packageDir, architecture);
    const entry = build.functions["mcp-tools"];
    if (!entry) throw new Error("manifest.json has no function mcp-tools.");

    const tables = new Map<string, dynamodb.CfnTable>();
    for (const [key, hashKey] of Object.entries(TOOL_TABLES)) {
      tables.set(key, new dynamodb.CfnTable(this, `Table-${key}`, {
        tableName: `${prefix}-tools-${key}`,
        billingMode: "PAY_PER_REQUEST",
        keySchema: [{ attributeName: hashKey, keyType: "HASH" }],
        attributeDefinitions: [{ attributeName: hashKey, attributeType: "S" }],
        sseSpecification: { sseEnabled: true, sseType: "KMS", kmsMasterKeyId: props.kmsKeyArn },
        pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      }));
    }
    this.tables = tables;
    const arn = (key: string): string => (tables.get(key) as dynamodb.CfnTable).attrArn;
    const name = (key: string): string => `${prefix}-tools-${key}`;

    if ((props.guardrailArn === undefined) !== (props.guardrailVersion === undefined)) {
      throw new Error("guardrailArn and guardrailVersion are set together.");
    }
    // Least privilege by table, from what tools.py does with each one.
    const policy = {
      Version: "2012-10-17",
      Statement: [
        { Sid: "ReadCustomersAndIssues", Effect: "Allow", Action: ["dynamodb:GetItem"], Resource: [arn("customers"), arn("issues")] },
        { Sid: "RefundsAndClaims", Effect: "Allow", Action: ["dynamodb:GetItem", "dynamodb:UpdateItem"], Resource: [arn("orders"), arn("claims")] },
        { Sid: "WriteRepoFiles", Effect: "Allow", Action: ["dynamodb:PutItem"], Resource: arn("repo") },
        // Spend a human approval token: look it up by its hash, then mark it used.
        { Sid: "SpendApprovals", Effect: "Allow", Action: ["dynamodb:GetItem", "dynamodb:UpdateItem"], Resource: props.approvalsTableArn },
        { Sid: "FindApprovalByTokenHash", Effect: "Allow", Action: ["dynamodb:Query"], Resource: `${props.approvalsTableArn}/index/token-hash-index` },
        // The claim compliance check applies the pinned guardrail to the stored claim text. A cross-Region profile needs the
        // permission in each destination Region, and the Automated Reasoning policy needs InvokeAutomatedReasoningPolicy:
        // without them ApplyGuardrail answered ValidationException (first live run). Mirrors modules/mcp-tools/main.tf.
        ...(props.guardrailArn !== undefined
          ? [{
              Sid: "ApplyClaimGuardrail", Effect: "Allow", Action: ["bedrock:ApplyGuardrail"],
              Resource: [props.guardrailArn, ...(props.guardrailProfileId !== undefined ? [`arn:${Stack.of(this).partition}:bedrock:*:${Stack.of(this).account}:guardrail-profile/${props.guardrailProfileId}`] : [])],
            }]
          : []),
        // The guardrail and its Automated Reasoning policy are encrypted with the data key; Bedrock decrypts them with the
        // caller's permission.
        ...(props.guardrailArn !== undefined
          ? [{ Sid: "DecryptGuardrail", Effect: "Allow", Action: "kms:Decrypt", Resource: props.kmsKeyArn, Condition: { StringEquals: { "kms:ViaService": `bedrock.${Stack.of(this).region}.amazonaws.com` } } }]
          : []),
        ...(props.guardrailArn !== undefined && props.automatedReasoningPolicyVersionArn !== undefined
          ? [{ Sid: "InvokeClaimReasoningPolicy", Effect: "Allow", Action: "bedrock:InvokeAutomatedReasoningPolicy", Resource: props.automatedReasoningPolicyVersionArn }]
          : []),
        {
          Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Resource: props.kmsKeyArn,
          Condition: { StringEquals: { "kms:ViaService": `dynamodb.${region}.amazonaws.com` } },
        },
      ],
    };

    this.function = new LambdaFunction(this, "Function", {
      ...props,
      name: `${prefix}-mcp-tools`,
      description: "MCP tools behind the Gateway Lambda targets: customers, claims, refunds, payments, issues and repository files.",
      packageFile: join(props.packageDir, entry.file),
      handler: entry.handler,
      timeoutSeconds: props.timeoutSeconds ?? 15,
      environment: {
        CUSTOMERS_TABLE: name("customers"),
        ORDERS_TABLE: name("orders"),
        CLAIMS_TABLE: name("claims"),
        ISSUES_TABLE: name("issues"),
        REPO_TABLE: name("repo"),
        APPROVALS_TABLE: props.approvalsTableName,
        ...(props.enableAdversarialFixtures ? { ADVERSARIAL_FIXTURES: "enabled" } : {}),
        ...(props.guardrailArn !== undefined ? { GUARDRAIL_ID: props.guardrailArn, GUARDRAIL_VERSION: props.guardrailVersion as string } : {}),
      },
      rolePolicies: { tools: policy },
    });
  }

  get lambdaArn(): string {
    return this.function.function.functionArn;
  }
}
