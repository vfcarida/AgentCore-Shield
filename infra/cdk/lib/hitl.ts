// Human approval for payments of 250 USD or more (ASI09): the approvals table, the state machine, the Lambda that the
// state machine waits on, the API behind the approval card, and the Lambda that serves it. Code: tools/step-functions.
// Mirrors infra/terraform/modules/hitl.
//
// Flow: the Gateway starts the state machine (the hitl-approval connector target) -> the register Lambda stores the Step
// Functions task token in the approvals table and notifies approvers -> an approver decides through the HTTP API (JWT) ->
// the callback Lambda finds the token by approval ID, enforces tenant and "not the requester", and calls SendTaskSuccess or
// SendTaskFailure. The task token never leaves those two Lambdas.
import { join } from "node:path";
import {
  Stack,
  aws_apigatewayv2 as apigw,
  aws_dynamodb as dynamodb,
  aws_iam as iam,
  aws_lambda as lambda,
  aws_logs as logs,
  aws_sns as sns,
  aws_stepfunctions as sfn,
} from "aws-cdk-lib";
import { Construct } from "constructs";
import type { ControlLibrary } from "./control-renderer.js";
import { type FunctionSettings, LambdaFunction, LOG_RETENTION, readBuild } from "./lambda-function.js";

export interface HitlProps extends FunctionSettings {
  readonly namePrefix: string;
  readonly packageDir: string;
  readonly controls: ControlLibrary;
  readonly kmsKeyArn: string;
  /**
   * SNS topic that notifies approvers, if you already have one. Undefined creates a topic of its own, encrypted with
   * kmsKeyArn, so approval details (amount, reason) do not go to the operational alerts.
   */
  readonly approvalTopicArn?: string;
  /** Key of the topic when it differs from kmsKeyArn. */
  readonly approvalTopicKmsKeyArn?: string;
  /** E-mail addresses subscribed to the topic that this construct creates. Each one has to confirm the first message. */
  readonly approverEmails?: readonly string[];
  /**
   * Cognito group whose members may decide approvals. The callback checks it besides the scope, because a Cognito
   * scope belongs to the app client, not to a user.
   */
  readonly approverGroup?: string;
  readonly jwtIssuer: string;
  /** Client IDs the API accepts. */
  readonly jwtAudience: readonly string[];
  /** Cognito resource server that prefixes custom scopes. */
  readonly resourceServerIdentifier?: string;
  readonly approverScope?: string;
  readonly tenantClaim?: string;
  readonly apiBurstLimit?: number;
  readonly apiRateLimit?: number;
}

export const APPROVAL_ROUTES = [
  "GET /approvals/pending",
  "POST /approvals/{approvalRequestId}/heartbeat",
  "POST /approvals/{approvalRequestId}/decision",
] as const;

export class Hitl extends Construct {
  readonly approvalsTable: dynamodb.CfnTable;
  readonly stateMachine: sfn.CfnStateMachine;
  readonly register: LambdaFunction;
  readonly callback: LambdaFunction;
  readonly api: apigw.CfnApi;
  readonly approvalsTableName: string;
  /** The topic that tells approvers about a request: the one this construct created, or the one you gave. */
  readonly approvalTopicArn: string;
  readonly approvalTopic?: sns.CfnTopic;

  constructor(scope: Construct, id: string, props: HitlProps) {
    super(scope, id);
    const { account, region, partition } = Stack.of(this);
    const prefix = props.namePrefix;
    const architecture = props.architecture ?? "arm64";
    if (props.jwtAudience.length === 0) throw new Error("jwtAudience must name at least one client ID. An empty audience would accept any client.");
    const retention = props.logRetentionDays ?? 30;
    if (!LOG_RETENTION.includes(retention)) throw new Error("logRetentionDays must be a value that CloudWatch Logs accepts.");
    const build = readBuild(props.packageDir, architecture);
    const entry = (key: string): { handler: string; file: string } => {
      const found = build.functions[key];
      if (!found) throw new Error(`manifest.json has no function ${key}.`);
      return found;
    };
    const approverGroup = props.approverGroup ?? "approvers";
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(approverGroup)) throw new Error("approverGroup must be a Cognito group name without white space.");
    const emails = props.approverEmails ?? [];
    if (emails.some((e) => !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e))) throw new Error("approverEmails must be e-mail addresses.");
    const tenantClaim = props.tenantClaim ?? "tenant_id";
    const apiScope = `${props.resourceServerIdentifier ?? "agentcore-shield"}/${props.approverScope ?? "hitl:approve"}`;
    const machineName = `${prefix}-high-value-disbursement-hitl`;
    this.approvalsTableName = `${prefix}-approvals`;

    // ---- approvals table (tools/step-functions approvals_store.table_definition) ----------------------
    this.approvalsTable = new dynamodb.CfnTable(this, "Approvals", {
      tableName: this.approvalsTableName,
      billingMode: "PAY_PER_REQUEST",
      keySchema: [{ attributeName: "approvalRequestId", keyType: "HASH" }],
      attributeDefinitions: ["approvalRequestId", "tenantId", "statusCreated", "approvalTokenHash"].map((attributeName) => ({ attributeName, attributeType: "S" })),
      globalSecondaryIndexes: [
        {
          // Pending approvals of a tenant, newest first.
          indexName: "tenant-status-index",
          keySchema: [{ attributeName: "tenantId", keyType: "HASH" }, { attributeName: "statusCreated", keyType: "RANGE" }],
          projection: { projectionType: "INCLUDE", nonKeyAttributes: ["approvalRequestId", "subjectId", "amountUsd", "reason", "status", "createdAt", "expiresAt", "requesterSub"] },
        },
        {
          // Spend an approval token: only the SHA-256 of the token is stored, never the token.
          indexName: "token-hash-index",
          keySchema: [{ attributeName: "approvalTokenHash", keyType: "HASH" }],
          projection: { projectionType: "INCLUDE", nonKeyAttributes: ["approvalRequestId", "tenantId", "subjectId", "amountUsd", "status", "tokenExpiresAt", "consumedAt"] },
        },
      ],
      sseSpecification: { sseEnabled: true, sseType: "KMS", kmsMasterKeyId: props.kmsKeyArn },
      pointInTimeRecoverySpecification: { pointInTimeRecoveryEnabled: true },
      deletionProtectionEnabled: props.deletionProtection !== false,
    });
    const tableArn = this.approvalsTable.attrArn;

    // ---- the topic that tells approvers about a request ----------------------------------------------------
    // Its own topic: the message carries the amount and the reason, and the operational alerts go to other people.
    if (props.approvalTopicArn === undefined) {
      this.approvalTopic = new sns.CfnTopic(this, "ApprovalsTopic", { topicName: `${prefix}-approvals`, kmsMasterKeyId: props.kmsKeyArn });
      new sns.CfnTopicPolicy(this, "ApprovalsTopicPolicy", {
        topics: [this.approvalTopic.ref],
        policyDocument: {
          Version: "2012-10-17",
          Statement: [{
            Sid: "DenyInsecureTransport", Effect: "Deny", Principal: "*", Action: ["sns:Publish", "sns:Subscribe"], Resource: this.approvalTopic.ref,
            Condition: { Bool: { "aws:SecureTransport": "false" } },
          }],
        },
      });
      // Each address has to confirm the first message.
      emails.forEach((email, i) => new sns.CfnSubscription(this, `Approver${i}`, { topicArn: this.approvalTopic?.ref as string, protocol: "email", endpoint: email }));
    }
    const topicArn = this.approvalTopic ? this.approvalTopic.ref : (props.approvalTopicArn as string);
    this.approvalTopicArn = topicArn;

    // ---- the register Lambda: the task the state machine waits on ------------------------------------
    const registerEntry = entry("hitl-register");
    this.register = new LambdaFunction(this, "Register", {
      ...props,
      name: `${prefix}-hitl-register`,
      description: "Stores the Step Functions task token of an approval and notifies approvers. The token is never returned or logged.",
      packageFile: join(props.packageDir, registerEntry.file),
      handler: registerEntry.handler,
      timeoutSeconds: 10,
      environment: { APPROVALS_TABLE: this.approvalsTableName, APPROVAL_TOPIC_ARN: topicArn },
      rolePolicies: {
        register: {
          Version: "2012-10-17",
          Statement: [
            { Sid: "StoreApproval", Effect: "Allow", Action: ["dynamodb:PutItem"], Resource: tableArn },
            { Sid: "NotifyApprovers", Effect: "Allow", Action: ["sns:Publish"], Resource: topicArn },
            {
              Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"],
              Resource: [...new Set([props.kmsKeyArn, props.approvalTopicKmsKeyArn ?? props.kmsKeyArn])],
              Condition: { StringEquals: { "kms:ViaService": [`dynamodb.${region}.amazonaws.com`, `sns.${region}.amazonaws.com`] } },
            },
          ],
        },
      },
    });

    // ---- the state machine, rendered from the control library -----------------------------------------
    const workflow = props.controls.render("hitl-approval-workflow", {
      hitl_register_function_arn: this.register.function.functionArn,
      approvals_table_name: this.approvalsTableName,
    });
    // Vended logs of the state machine. Execution data is not logged (level ERROR, no execution data).
    const machineLogs = new logs.CfnLogGroup(this, "MachineLogs", {
      logGroupName: `/aws/vendedlogs/states/${machineName}`,
      retentionInDays: retention,
      kmsKeyId: props.kmsKeyArn,
    });
    const machineRole = new iam.CfnRole(this, "MachineRole", {
      roleName: machineName,
      assumeRolePolicyDocument: {
        Version: "2012-10-17",
        Statement: [{
          Effect: "Allow", Principal: { Service: "states.amazonaws.com" }, Action: "sts:AssumeRole",
          Condition: {
            StringEquals: { "aws:SourceAccount": account },
            ArnLike: { "aws:SourceArn": `arn:${partition}:states:${region}:${account}:stateMachine:${machineName}` },
          },
        }],
      },
      policies: [{
        policyName: "approval-workflow",
        policyDocument: {
          Version: "2012-10-17",
          Statement: [
            { Sid: "InvokeRegister", Effect: "Allow", Action: ["lambda:InvokeFunction"], Resource: this.register.function.functionArn },
            // MarkExpired: a heartbeat or total timeout marks the approval EXPIRED.
            { Sid: "MarkExpired", Effect: "Allow", Action: ["dynamodb:UpdateItem"], Resource: tableArn },
            {
              Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Resource: props.kmsKeyArn,
              Condition: { StringEquals: { "kms:ViaService": `dynamodb.${region}.amazonaws.com` } },
            },
            // Log delivery actions have no resource-level permissions (docs/adr/0001-wildcard-resources.md).
            {
              Sid: "DeliverLogs", Effect: "Allow", Resource: "*",
              Action: [
                "logs:CreateLogDelivery", "logs:GetLogDelivery", "logs:UpdateLogDelivery", "logs:DeleteLogDelivery",
                "logs:ListLogDeliveries", "logs:PutResourcePolicy", "logs:DescribeResourcePolicies", "logs:DescribeLogGroups",
              ],
            },
          ],
        },
      }],
    });
    this.stateMachine = new sfn.CfnStateMachine(this, "StateMachine", {
      stateMachineName: machineName,
      stateMachineType: "STANDARD",
      roleArn: machineRole.attrArn,
      definitionString: workflow.text,
      loggingConfiguration: {
        level: "ERROR",
        includeExecutionData: false,
        destinations: [{ cloudWatchLogsLogGroup: { logGroupArn: machineLogs.attrArn } }],
      },
      tracingConfiguration: { enabled: props.adotLayerArn !== undefined },
    });
    this.stateMachine.addDependency(machineRole);

    // ---- the callback Lambda and the API behind the approval card -------------------------------------
    const callbackEntry = entry("hitl-callback");
    this.callback = new LambdaFunction(this, "Callback", {
      ...props,
      name: `${prefix}-hitl-callback`,
      description: "API of the approval card: lists pending approvals and records a decision. Enforces tenant, scope, approver group and not-the-requester.",
      packageFile: join(props.packageDir, callbackEntry.file),
      handler: callbackEntry.handler,
      timeoutSeconds: 10,
      environment: { APPROVALS_TABLE: this.approvalsTableName, TENANT_CLAIM: tenantClaim, APPROVER_GROUP: approverGroup },
      rolePolicies: {
        callback: {
          Version: "2012-10-17",
          Statement: [
            { Sid: "ReadAndDecideApprovals", Effect: "Allow", Action: ["dynamodb:GetItem", "dynamodb:UpdateItem"], Resource: tableArn },
            { Sid: "ListPendingApprovals", Effect: "Allow", Action: ["dynamodb:Query"], Resource: `${tableArn}/index/tenant-status-index` },
            // SendTask* take a task token, not a resource, so there is nothing narrower to name.
            { Sid: "AnswerTheWaitingTask", Effect: "Allow", Action: ["states:SendTaskSuccess", "states:SendTaskFailure", "states:SendTaskHeartbeat"], Resource: "*" },
            {
              Sid: "UseDataKey", Effect: "Allow", Action: ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"], Resource: props.kmsKeyArn,
              Condition: { StringEquals: { "kms:ViaService": `dynamodb.${region}.amazonaws.com` } },
            },
          ],
        },
      },
    });

    this.api = new apigw.CfnApi(this, "Api", {
      name: `${prefix}-approvals`,
      description: "Approval card API (tools/step-functions hitl_callback). JWT only.",
      protocolType: "HTTP",
    });
    const authorizer = new apigw.CfnAuthorizer(this, "Jwt", {
      apiId: this.api.ref,
      name: "cognito",
      authorizerType: "JWT",
      identitySource: ["$request.header.Authorization"],
      jwtConfiguration: { issuer: props.jwtIssuer, audience: [...props.jwtAudience] },
    });
    const integration = new apigw.CfnIntegration(this, "Integration", {
      apiId: this.api.ref,
      integrationType: "AWS_PROXY",
      integrationUri: this.callback.function.functionArn,
      payloadFormatVersion: "2.0",
    });
    // Every route needs the JWT and the approver scope. The Lambda checks the scope again (fail closed).
    APPROVAL_ROUTES.forEach((routeKey, i) => {
      new apigw.CfnRoute(this, `Route${i}`, {
        apiId: this.api.ref,
        routeKey,
        target: `integrations/${integration.ref}`,
        authorizationType: "JWT",
        authorizerId: authorizer.ref,
        authorizationScopes: [apiScope],
      });
    });
    new apigw.CfnStage(this, "Stage", {
      apiId: this.api.ref,
      stageName: "$default",
      autoDeploy: true,
      defaultRouteSettings: { throttlingBurstLimit: props.apiBurstLimit ?? 20, throttlingRateLimit: props.apiRateLimit ?? 10 },
    });
    new lambda.CfnPermission(this, "ApiPermission", {
      action: "lambda:InvokeFunction",
      functionName: this.callback.function.functionName,
      principal: "apigateway.amazonaws.com",
      sourceArn: `arn:${partition}:execute-api:${region}:${account}:${this.api.ref}/*/*`,
    });
  }

  get stateMachineArn(): string {
    return this.stateMachine.attrArn;
  }

  get apiEndpoint(): string {
    return this.api.attrApiEndpoint;
  }
}
