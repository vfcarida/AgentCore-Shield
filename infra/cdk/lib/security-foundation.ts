// Customer managed keys, the Cognito user pool for the Playground and the JWT authorizers, the cost budget
// and anomaly detection, and the alerts topic with the drift alarms and dashboard. Mirrors
// infra/terraform/modules/security-foundation.
import {
  Aws,
  Stack,
  aws_budgets as budgets,
  aws_ce as ce,
  aws_cloudwatch as cloudwatch,
  aws_cognito as cognito,
  aws_events as events,
  aws_kms as kms,
  aws_lambda as lambda,
  aws_sns as sns,
} from "aws-cdk-lib";
import { Construct } from "constructs";

/** Scopes the Cedar policies check. Same defaults as the Terraform module (see variables.tf). */
export const DEFAULT_OAUTH_SCOPES: Readonly<Record<string, string>> = {
  "agents:invoke": "Invoke the AgentCore Shield agents",
  "triage:read": "Classify claims and search runbooks",
  "policy-audit:review": "Check claims against policy and approve them",
  "memory-forensics:read": "Read memory events and quarantined records",
  "memory-forensics:write": "Write investigation notes to memory",
  "finance:refund": "Request refunds through the finance tools",
  "finance:disburse": "Pay approved claims through the finance tools",
  "hitl:approve": "Decide human approvals of payments of 250 USD or more (never your own request)",
};

/** The three scopes that the demo tools check (finding F2). They are not issued unless you ask for them. */
export const DEMO_OAUTH_SCOPES: Readonly<Record<string, string>> = {
  "public-issue:read": "Read public issues (demo tool; its text is untrusted)",
  "private-repo:write": "Write files to the private repository (demo tool)",
  "customer-db:read": "Read customer records (demo tool)",
};

export const DRIFT_NAMESPACE = "AgentCoreShield/Drift";
export const DRIFT_METRIC = "DriftDetected";
/** CloudTrail event names the policy-change rule alerts on. */
export const POLICY_CHANGE_EVENTS = ["UpdateGateway", "DeleteGateway", "CreatePolicy", "UpdatePolicy", "DeletePolicy", "UpdatePolicyEngine", "DeletePolicyEngine"] as const;

export interface SecurityFoundationProps {
  readonly namePrefix: string;
  readonly cognitoDomainPrefix: string;
  readonly callbackUrls: readonly string[];
  readonly logoutUrls?: readonly string[];
  readonly cognitoDeletionProtection?: boolean;
  /** Days a deleted key waits before it is deleted, 7 to 30. Default 30. */
  readonly kmsDeletionWindowDays?: number;
  /** Alert the alerts topic when a Gateway, policy or policy engine is changed. Default true. */
  readonly alertOnPolicyChanges?: boolean;
  /** ON (default) makes every user set up a TOTP authenticator at the first sign-in. OPTIONAL lets users choose. Cognito sets this for the whole pool, not per group. */
  readonly mfaConfiguration?: "ON" | "OPTIONAL";
  readonly resourceServerIdentifier?: string;
  readonly oauthScopes?: Readonly<Record<string, string>>;
  /** Cognito group of the people who may decide human approvals. The approval API refuses everyone else. */
  readonly approverGroupName?: string;
  /** Also issue the three scopes that the demo tools check (finding F2). Off by default. */
  readonly enableDemoScopes?: boolean;
  readonly monthlyBudgetUsd?: number;
  readonly costAllocationTagKey?: string;
  readonly costAllocationTagValue?: string;
  readonly alertEmails?: readonly string[];
  readonly createAnomalyMonitor?: boolean;
  readonly existingAnomalyMonitorArn?: string;
  readonly anomalyThresholdUsd?: number;
}

export class SecurityFoundation extends Construct {
  readonly dataKey: kms.CfnKey;
  readonly cardSigningKey: kms.CfnKey;
  readonly userPool: cognito.CfnUserPool;
  readonly webClient: cognito.CfnUserPoolClient;
  readonly approverGroupName: string;
  readonly alertsTopic: sns.CfnTopic;
  readonly oauthScopes: Readonly<Record<string, string>>;
  /** JWT issuer of the user pool. */
  readonly issuer: string;
  /** OIDC discovery URL for the AgentCore JWT authorizers. */
  readonly discoveryUrl: string;

  constructor(scope: Construct, id: string, props: SecurityFoundationProps) {
    super(scope, id);
    if (props.mfaConfiguration !== undefined && !["ON", "OPTIONAL"].includes(props.mfaConfiguration)) {
      throw new Error("mfaConfiguration must be ON or OPTIONAL. There is no OFF: the approvals of payments depend on who signed in.");
    }
    const window = props.kmsDeletionWindowDays ?? 30;
    const alertOnPolicyChanges = props.alertOnPolicyChanges !== false;
    if (!Number.isInteger(window) || window < 7 || window > 30) throw new Error("kmsDeletionWindowDays must be a whole number from 7 to 30.");
    const stack = Stack.of(this);
    const account = stack.account;
    const partition = stack.partition;
    const region = stack.region;
    const prefix = props.namePrefix;
    const emails = [...new Set(props.alertEmails ?? [])];

    if (props.callbackUrls.length === 0 || !props.callbackUrls.every((u) => u.startsWith("https://"))) {
      throw new Error("callbackUrls must be a non-empty list of https URLs.");
    }
    if ((props.logoutUrls ?? []).some((u) => !u.startsWith("https://"))) {
      throw new Error("logoutUrls must be https URLs.");
    }

    // ---- keys -------------------------------------------------------------------------------------
    // One customer managed key for AgentCore data at rest. The root statement is the standard KMS one
    // (docs/adr/0001-wildcard-resources.md).
    this.dataKey = new kms.CfnKey(this, "DataKey", {
      description: `${prefix} AgentCore data at rest`,
      keyUsage: "ENCRYPT_DECRYPT",
      enableKeyRotation: true,
      rotationPeriodInDays: 365,
      pendingWindowInDays: window,
      keyPolicy: {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "AccountRootAdministers",
            Effect: "Allow",
            Principal: { AWS: `arn:${partition}:iam::${account}:root` },
            Action: "kms:*",
            Resource: "*",
          },
          {
            Sid: "S3VectorsIndexing",
            Effect: "Allow",
            Principal: { Service: "indexing.s3vectors.amazonaws.com" },
            Action: "kms:Decrypt",
            Resource: "*",
            Condition: {
              StringEquals: { "aws:SourceAccount": account },
              ArnLike: { "aws:SourceArn": `arn:${partition}:s3vectors:${region}:${account}:bucket/*` },
              "ForAnyValue:StringEquals": { "kms:EncryptionContextKeys": ["aws:s3vectors:arn", "aws:s3vectors:resource-id"] },
            },
          },
          {
            Sid: "CloudWatchLogsGroups",
            Effect: "Allow",
            Principal: { Service: `logs.${region}.amazonaws.com` },
            Action: ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"],
            Resource: "*",
            Condition: { ArnLike: { "kms:EncryptionContext:aws:logs:arn": `arn:${partition}:logs:${region}:${account}:log-group:*` } },
          },
          {
            Sid: "AlertsTopicEncryption",
            Effect: "Allow",
            Principal: { Service: ["sns.amazonaws.com", "cloudwatch.amazonaws.com", "events.amazonaws.com"] },
            Action: ["kms:GenerateDataKey*", "kms:Decrypt"],
            Resource: "*",
            Condition: { StringEquals: { "aws:SourceAccount": account } },
          },
        ],
      },
    });
    new kms.CfnAlias(this, "DataKeyAlias", { aliasName: `alias/${prefix}-data`, targetKeyId: this.dataKey.ref });

    // ES256 key for A2A Agent Card JWS signatures and the signed registry manifest. KMS does not rotate
    // asymmetric keys, so a new key id (kid) is the rotation path.
    this.cardSigningKey = new kms.CfnKey(this, "CardSigningKey", {
      description: `${prefix} A2A Agent Card and manifest signing (ES256)`,
      keyUsage: "SIGN_VERIFY",
      keySpec: "ECC_NIST_P256",
      pendingWindowInDays: window,
    });
    new kms.CfnAlias(this, "CardSigningKeyAlias", { aliasName: `alias/${prefix}-card-signing`, targetKeyId: this.cardSigningKey.ref });

    // ---- Cognito ----------------------------------------------------------------------------------
    this.oauthScopes = { ...(props.oauthScopes ?? DEFAULT_OAUTH_SCOPES), ...(props.enableDemoScopes ? DEMO_OAUTH_SCOPES : {}) };
    const resourceServerId = props.resourceServerIdentifier ?? "agentcore-shield";
    this.userPool = new cognito.CfnUserPool(this, "UserPool", {
      userPoolName: `${prefix}-users`,
      deletionProtection: props.cognitoDeletionProtection === false ? "INACTIVE" : "ACTIVE",
      mfaConfiguration: props.mfaConfiguration ?? "ON",
      enabledMfas: ["SOFTWARE_TOKEN_MFA"],
      usernameAttributes: ["email"],
      autoVerifiedAttributes: ["email"],
      // Access token customization (the V2_0 pre token generation event) needs the Essentials tier.
      userPoolTier: "ESSENTIALS",
      // The tenant of the user. An administrator sets it; the app client cannot write it (writeAttributes below), so a
      // user cannot choose a tenant. The pre token generation trigger copies it into the tokens as the tenant_id claim.
      schema: [{ name: "tenant_id", attributeDataType: "String", mutable: true, developerOnlyAttribute: false, stringAttributeConstraints: { minLength: "1", maxLength: "128" } }],
      policies: {
        passwordPolicy: {
          minimumLength: 14,
          requireLowercase: true,
          requireUppercase: true,
          requireNumbers: true,
          requireSymbols: true,
          temporaryPasswordValidityDays: 3,
        },
      },
      // Users are invited; there is no public sign-up.
      adminCreateUserConfig: { allowAdminCreateUserOnly: true },
      accountRecoverySetting: { recoveryMechanisms: [{ name: "verified_email", priority: 1 }] },
    });
    this.issuer = `https://cognito-idp.${region}.amazonaws.com/${this.userPool.ref}`;
    this.discoveryUrl = `${this.issuer}/.well-known/openid-configuration`;
    // The approval API checks this group besides the scope hitl:approve. A scope belongs to the app client, so every
    // user of the client could ask for it; the group is what separates an approver from other users.
    this.approverGroupName = props.approverGroupName ?? "approvers";
    if (!/^[A-Za-z0-9_.-]{1,128}$/.test(this.approverGroupName)) throw new Error("approverGroupName must be a Cognito group name without white space.");
    new cognito.CfnUserPoolGroup(this, "ApproversGroup", {
      groupName: this.approverGroupName,
      userPoolId: this.userPool.ref,
      description: "May decide human approvals of payments of 250 USD or more. Never the person who asked.",
    });
    new cognito.CfnUserPoolDomain(this, "UserPoolDomain", { domain: props.cognitoDomainPrefix, userPoolId: this.userPool.ref });
    const resourceServer = new cognito.CfnUserPoolResourceServer(this, "ResourceServer", {
      identifier: resourceServerId,
      name: `${prefix}-api`,
      userPoolId: this.userPool.ref,
      scopes: Object.entries(this.oauthScopes).map(([scopeName, scopeDescription]) => ({ scopeName, scopeDescription })),
    });
    // Public client: the Playground BFF uses PKCE S256 and holds no client secret.
    this.webClient = new cognito.CfnUserPoolClient(this, "WebClient", {
      clientName: `${prefix}-playground`,
      userPoolId: this.userPool.ref,
      generateSecret: false,
      allowedOAuthFlowsUserPoolClient: true,
      allowedOAuthFlows: ["code"],
      allowedOAuthScopes: ["openid", "email", ...Object.keys(this.oauthScopes).map((s) => `${resourceServerId}/${s}`)],
      supportedIdentityProviders: ["COGNITO"],
      callbackUrLs: [...props.callbackUrls],
      logoutUrLs: [...(props.logoutUrls ?? [])],
      explicitAuthFlows: ["ALLOW_REFRESH_TOKEN_AUTH"],
      preventUserExistenceErrors: "ENABLED",
      // Users may change these. custom:tenant_id is not among them: only an administrator sets the tenant.
      writeAttributes: ["email", "name"],
      enableTokenRevocation: true,
      accessTokenValidity: 60,
      idTokenValidity: 60,
      refreshTokenValidity: 12,
      tokenValidityUnits: { accessToken: "minutes", idToken: "minutes", refreshToken: "hours" },
    });
    this.webClient.addResourceDependency(resourceServer);

    // ---- cost budget and anomaly detection ----------------------------------------------------------
    const tagKey = props.costAllocationTagKey ?? "project";
    const tagValue = props.costAllocationTagValue ?? "agentcore-shield";
    new budgets.CfnBudget(this, "MonthlyBudget", {
      budget: {
        budgetName: `${prefix}-monthly`,
        budgetType: "COST",
        budgetLimit: { amount: props.monthlyBudgetUsd ?? 50, unit: "USD" },
        timeUnit: "MONTHLY",
        // Budgets tag filter format: user:<key>$<value>
        costFilters: { TagKeyValue: [`user:${tagKey}$${tagValue}`] },
      },
      notificationsWithSubscribers:
        emails.length > 0
          ? ([
              { type: "ACTUAL", threshold: 80 },
              { type: "FORECASTED", threshold: 100 },
            ] as const).map((n) => ({
              notification: { notificationType: n.type, comparisonOperator: "GREATER_THAN", threshold: n.threshold, thresholdType: "PERCENTAGE" },
              subscribers: emails.map((address) => ({ subscriptionType: "EMAIL", address })),
            }))
          : undefined,
    });

    let monitorArn = props.existingAnomalyMonitorArn;
    if (props.createAnomalyMonitor ?? true) {
      monitorArn = new ce.CfnAnomalyMonitor(this, "AnomalyMonitor", {
        monitorName: `${prefix}-services`,
        monitorType: "DIMENSIONAL",
        monitorDimension: "SERVICE",
      }).attrMonitorArn;
    }
    if (emails.length > 0) {
      if (!monitorArn) throw new Error("Set existingAnomalyMonitorArn when createAnomalyMonitor is false.");
      new ce.CfnAnomalySubscription(this, "AnomalySubscription", {
        subscriptionName: `${prefix}-anomalies`,
        frequency: "DAILY",
        monitorArnList: [monitorArn],
        subscribers: emails.map((address) => ({ type: "EMAIL", address })),
        thresholdExpression: JSON.stringify({
          Dimensions: { Key: "ANOMALY_TOTAL_IMPACT_ABSOLUTE", MatchOptions: ["GREATER_THAN_OR_EQUAL"], Values: [(props.anomalyThresholdUsd ?? 10).toFixed(2)] },
        }),
      });
    }

    // ---- alerts topic, drift alarms and dashboard -------------------------------------------------
    this.alertsTopic = new sns.CfnTopic(this, "AlertsTopic", { topicName: `${prefix}-alerts`, kmsMasterKeyId: this.dataKey.attrArn });
    new sns.CfnTopicPolicy(this, "AlertsTopicPolicy", {
      topics: [this.alertsTopic.ref],
      policyDocument: {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "DenyInsecureTransport",
            Effect: "Deny",
            Principal: "*",
            Action: ["sns:Publish", "sns:Subscribe"],
            Resource: this.alertsTopic.ref,
            Condition: { Bool: { "aws:SecureTransport": "false" } },
          },
          {
            Sid: "CloudWatchAlarmsPublish",
            Effect: "Allow",
            Principal: { Service: "cloudwatch.amazonaws.com" },
            Action: "sns:Publish",
            Resource: this.alertsTopic.ref,
            Condition: {
              StringEquals: { "aws:SourceAccount": account },
              ArnLike: { "aws:SourceArn": `arn:${partition}:cloudwatch:${region}:${account}:alarm:${prefix}-*` },
            },
          },
          // The policy-change rule below publishes here.
          ...(alertOnPolicyChanges
            ? [{
                Sid: "PolicyChangeRulePublishes",
                Effect: "Allow",
                Principal: { Service: "events.amazonaws.com" },
                Action: "sns:Publish",
                Resource: this.alertsTopic.ref,
                Condition: { ArnEquals: { "aws:SourceArn": `arn:${partition}:events:${region}:${account}:rule/${prefix}-policy-changes` } },
              }]
            : []),
        ],
      },
    });
    emails.forEach((email, i) => new sns.CfnSubscription(this, `AlertsEmail${i}`, { topicArn: this.alertsTopic.ref, protocol: "email", endpoint: email }));
    // Every call that can weaken the policy engine (UpdateGateway can switch ENFORCE to LOG_ONLY or detach it). The same
    // actions as control-library/iam-scp/policy-mode-guard-scp.json; scripts/tests/test_policy_mode_guard.py keeps them equal.
    // Detection only: the SCP is what denies. Mirrors modules/security-foundation/alerts.tf.
    if (alertOnPolicyChanges) {
      new events.CfnRule(this, "PolicyChangesRule", {
        name: `${prefix}-policy-changes`,
        description: "A Gateway, policy or policy engine was changed. See docs/RUNBOOK.md (Policy-mode change).",
        eventPattern: {
          "detail-type": ["AWS API Call via CloudTrail"],
          detail: { eventSource: ["bedrock-agentcore.amazonaws.com"], eventName: [...POLICY_CHANGE_EVENTS] },
        },
        targets: [{ id: "alerts-topic", arn: this.alertsTopic.ref }],
      });
    }

    const driftDetected = new cloudwatch.CfnAlarm(this, "DriftDetectedAlarm", {
      alarmName: `${prefix}-drift-detected`,
      alarmDescription: "A drift-detection run found resources changed outside the IaC. See docs/DRIFT_DETECTION.md.",
      namespace: DRIFT_NAMESPACE,
      metricName: DRIFT_METRIC,
      statistic: "Maximum",
      period: 86400,
      evaluationPeriods: 1,
      threshold: 1,
      comparisonOperator: "GreaterThanOrEqualToThreshold",
      treatMissingData: "notBreaching",
      alarmActions: [this.alertsTopic.ref],
    });
    const driftCheckMissing = new cloudwatch.CfnAlarm(this, "DriftCheckMissingAlarm", {
      alarmName: `${prefix}-drift-check-missing`,
      alarmDescription: "The drift check has not reported for two days. It may be skipped, failing before the report, or disabled.",
      namespace: DRIFT_NAMESPACE,
      metricName: DRIFT_METRIC,
      statistic: "SampleCount",
      period: 86400,
      evaluationPeriods: 2,
      threshold: 1,
      comparisonOperator: "LessThanThreshold",
      treatMissingData: "breaching",
      alarmActions: [this.alertsTopic.ref],
    });
    new cloudwatch.CfnDashboard(this, "DriftDashboard", {
      dashboardName: `${prefix}-drift-detection`,
      dashboardBody: stack.toJsonString({
        widgets: [
          { type: "metric", x: 0, y: 0, width: 12, height: 6, properties: { title: "Runs that found drift (daily maximum)", region: Aws.REGION, view: "timeSeries", stat: "Maximum", period: 86400, metrics: [[DRIFT_NAMESPACE, DRIFT_METRIC]], yAxis: { left: { min: 0, max: 1 } } } },
          { type: "metric", x: 12, y: 0, width: 12, height: 6, properties: { title: "Runs that reported (a gap means the check did not run)", region: Aws.REGION, view: "timeSeries", stat: "SampleCount", period: 86400, metrics: [[DRIFT_NAMESPACE, DRIFT_METRIC]] } },
          { type: "alarm", x: 0, y: 6, width: 24, height: 3, properties: { title: "Drift alarms", alarms: [driftDetected.attrArn, driftCheckMissing.attrArn] } },
        ],
      }),
    });
  }

  /**
   * Attach the pre token generation trigger (event version V2_0) that copies custom:tenant_id into the access token
   * as tenant_id. Without it, Cognito tokens carry no tenant and every tenant-scoped tool call is denied.
   */
  attachTenantClaimTrigger(functionArn: string): void {
    this.userPool.lambdaConfig = { preTokenGenerationConfig: { lambdaArn: functionArn, lambdaVersion: "V2_0" } };
    new lambda.CfnPermission(this, "TenantClaimInvoke", {
      action: "lambda:InvokeFunction",
      functionName: functionArn,
      principal: "cognito-idp.amazonaws.com",
      sourceArn: this.userPool.attrArn,
    });
  }
}
