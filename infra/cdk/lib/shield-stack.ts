// AgentCore Shield on CDK. One stack, one construct per Terraform module, so the deployed result matches
// infra/terraform (steering 10-iac-parity-cdk-tf). Controls come only from control-library/.
import { readdirSync } from "node:fs";
import { resolve } from "node:path";
import { Annotations, Lazy, Stack, type StackProps, Tags } from "aws-cdk-lib";
import type { Construct } from "constructs";
import type { ShieldConfig } from "./config.js";
import { ControlLibrary } from "./control-renderer.js";
import { GatewayPolicy } from "./gateway-policy.js";
import { GuardrailsAr } from "./guardrails-ar.js";
import { AuditTrail } from "./audit-trail.js";
import { Canary } from "./canary.js";
import { GdprErasure } from "./gdpr-erasure.js";
import { Hitl } from "./hitl.js";
import { IdentityObo } from "./identity-obo.js";
import { Lambdas } from "./lambdas.js";
import { McpTools } from "./mcp-tools.js";
import { MemoryS3Vectors } from "./memory-s3vectors.js";
import { OrgScps } from "./org-scps.js";
import { RegistryObs } from "./registry-obs.js";
import { RegistryPublisher } from "./registry-publisher.js";
import { RuntimeV2 } from "./runtime-v2.js";
import { Slo } from "./slo.js";
import { SecurityFoundation } from "./security-foundation.js";

export const CONTROL_LIBRARY_DIR = resolve(__dirname, "..", "..", "..", "control-library");
export const TOOL_SCHEMA_DIR = resolve(__dirname, "..", "..", "..", "tools", "mcp-lambdas", "schemas");
/** Schemas that only exist for the pin guard: no tool Lambda serves them. */
export const PIN_ONLY_SCHEMAS: readonly string[] = ["triage-tools", "memory-forensics"];

export interface ShieldStackProps extends StackProps {
  readonly config: ShieldConfig;
  /** Override for tests. */
  readonly controlLibraryDir?: string;
}

export class ShieldStack extends Stack {
  readonly controls: ControlLibrary;
  readonly securityFoundation: SecurityFoundation;
  readonly guardrailsAr: GuardrailsAr;
  readonly gatewayPolicy: GatewayPolicy;
  readonly memoryS3Vectors: MemoryS3Vectors;
  readonly identityObo?: IdentityObo;
  readonly lambdas?: Lambdas;
  readonly hitl?: Hitl;
  readonly mcpTools?: McpTools;
  readonly gdprErasure?: GdprErasure;
  readonly auditTrail?: AuditTrail;
  readonly canary?: Canary;
  readonly registryPublisher?: RegistryPublisher;
  readonly slo?: Slo;
  readonly runtimeV2: RuntimeV2;
  readonly registryObs: RegistryObs;
  readonly orgScps?: OrgScps;

  constructor(scope: Construct, id: string, props: ShieldStackProps) {
    super(scope, id, props);
    const { config } = props;
    this.controls = new ControlLibrary(props.controlLibraryDir ?? CONTROL_LIBRARY_DIR);

    Tags.of(this).add("project", "agentcore-shield");
    Tags.of(this).add("environment", config.environment);
    Tags.of(this).add("managed_by", "cdk");

    this.securityFoundation = new SecurityFoundation(this, "SecurityFoundation", {
      namePrefix: config.namePrefix,
      cognitoDomainPrefix: config.cognitoDomainPrefix,
      callbackUrls: config.callbackUrls,
      logoutUrls: config.logoutUrls,
      cognitoDeletionProtection: config.cognitoDeletionProtection && config.deletionProtection,
      kmsDeletionWindowDays: config.kmsDeletionWindowDays,
      alertOnPolicyChanges: config.alertOnPolicyChanges,
      mfaConfiguration: config.cognitoMfaConfiguration,
      enableDemoScopes: config.enableDemoScopes,
      alertEmails: config.alertEmails,
    });

    this.guardrailsAr = new GuardrailsAr(this, "GuardrailsAr", {
      namePrefix: config.namePrefix,
      controls: this.controls,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      createAutomatedReasoningPolicy: config.createAutomatedReasoningPolicy,
    });

    // The Memory resource policy names the HTTP Gateway, and the HTTP Gateway role names the Memory. Both are
    // resolved at synth time, so there is no cycle: the policy is a separate resource.
    const httpGatewayArn = Lazy.string({ produce: () => this.gatewayPolicy.httpGateway?.attrGatewayArn ?? "" });
    const httpGatewayRoleArn = Lazy.string({ produce: () => this.gatewayPolicy.httpGatewayRole?.attrArn ?? "" });
    this.memoryS3Vectors = new MemoryS3Vectors(this, "MemoryS3Vectors", {
      namePrefix: config.namePrefix,
      controls: this.controls,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      attachGatewayOnlyPolicy: config.createHttpGateway,
      memoryGatewayArn: config.createHttpGateway ? httpGatewayArn : undefined,
      memoryGatewayRoleArn: config.createHttpGateway ? httpGatewayRoleArn : undefined,
      vectorBucketName: config.vectorBucketName,
      vectorWriterRoleArns: config.vectorWriterRoleArns,
      vectorReaderRoleArns: config.vectorReaderRoleArns,
    });

    if (config.obo) {
      this.identityObo = new IdentityObo(this, "IdentityObo", {
        namePrefix: config.namePrefix,
        clientCredentialsSecretArn: config.obo.clientCredentialsSecretArn,
        downstreamDiscoveryUrl: config.obo.downstreamDiscoveryUrl,
        credentialsMode: config.obo.credentialsMode,
        externalClientId: config.obo.externalClientId,
        oboGrantType: config.obo.grantType,
      });
    }
    for (const [key, r] of Object.entries(config.runtimes)) {
      if (r.useObo && !this.identityObo) throw new Error(`runtime ${key} sets useObo but no obo settings are configured.`);
    }
    const oboProviderArn = this.identityObo?.provider.attrCredentialProviderArn;
    this.runtimeV2 = new RuntimeV2(this, "RuntimeV2", {
      namePrefix: config.namePrefix,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      jwtDiscoveryUrl: this.securityFoundation.discoveryUrl,
      jwtAllowedClients: [this.securityFoundation.webClient.ref],
      privateVpc: config.privateVpc,
      // No runtime applies the guardrail itself: the policy auditor's check runs in the MCP tools Lambda behind the
      // Gateway, so the runtime roles get no bedrock:ApplyGuardrail. Mirrors infra/terraform/main.tf.
      vectorIndexArn: this.memoryS3Vectors.vectorIndex.attrIndexArn,
      runtimes: Object.fromEntries(
        Object.entries(config.runtimes).map(([key, r]) => [key, {
          ...r,
          oauth2CredentialProviderArns: r.useObo && oboProviderArn ? [oboProviderArn] : [],
          oauth2SecretArns: r.useObo ? [...(this.identityObo?.secretArns ?? [])] : [],
          kmsSignKeyArns: r.signCards ? [this.securityFoundation.cardSigningKey.attrArn] : [],
        }]),
      ),
      extraLogSources: {
        "gateway-mcp": { arn: Lazy.string({ produce: () => this.gatewayPolicy.mcpGateway.attrGatewayArn }) },
        ...(config.createHttpGateway ? { "gateway-http": { arn: httpGatewayArn } } : {}),
        memory: { arn: this.memoryS3Vectors.memory.attrMemoryArn },
      },
    });
    const runtimeTargets = Object.fromEntries(
      config.httpGatewayRuntimeTargets.map((key) => {
        const runtime = this.runtimeV2.runtimes.get(key);
        if (!runtime) throw new Error(`httpGatewayRuntimeTargets names ${key}, which is not a runtime.`);
        return [key, { runtimeArn: runtime.attrAgentRuntimeArn, description: `AgentCore Runtime ${key}` }];
      }),
    );

    const packageDir = config.lambdaPackageDir === "" ? resolve(CONTROL_LIBRARY_DIR, "..", "dist", "lambdas") : config.lambdaPackageDir;
    const lambdaSettings = {
      packageDir,
      architecture: config.lambdaArchitecture,
      adotLayerArn: config.adotLayerArn === "" ? undefined : config.adotLayerArn,
      adotSamplingRatio: config.adotSamplingRatio,
      logRetentionDays: config.logRetentionDays,
      deletionProtection: config.deletionProtection,
    };

    // The interceptors are created before the Gateway that calls them, so the request interceptor finds the
    // Gateway by name (`<prefix>-mcp`).
    if (config.createLambdas) {
      this.lambdas = new Lambdas(this, "Lambdas", {
        namePrefix: config.namePrefix,
        packageDir,
        kmsKeyArn: this.securityFoundation.dataKey.attrArn,
        alertTopicArn: this.securityFoundation.alertsTopic.ref,
        gatewayName: `${config.namePrefix}-mcp`,
        architecture: config.lambdaArchitecture,
        adotLayerArn: config.adotLayerArn === "" ? undefined : config.adotLayerArn,
        adotSamplingRatio: config.adotSamplingRatio,
        logRetentionDays: config.logRetentionDays,
        deletionProtection: config.deletionProtection,
      });
      // The tenant claim trigger is created with the interceptors. Without createLambdas, attach your own trigger.
      this.securityFoundation.attachTenantClaimTrigger(this.lambdas.tenantClaim.functionArn);
    }

    if (config.createHitl) {
      this.hitl = new Hitl(this, "Hitl", {
        ...lambdaSettings,
        namePrefix: config.namePrefix,
        controls: this.controls,
        kmsKeyArn: this.securityFoundation.dataKey.attrArn,
        approvalTopicArn: config.hitlApprovalTopicArn === "" ? undefined : config.hitlApprovalTopicArn,
        approverEmails: config.approverEmails,
        approverGroup: this.securityFoundation.approverGroupName,
        jwtIssuer: this.securityFoundation.issuer,
        jwtAudience: [this.securityFoundation.webClient.ref],
      });
    }
    if (config.createMcpTools) {
      if (!this.hitl) throw new Error("createMcpTools needs createHitl: the finance tools check the approvals table.");
      this.mcpTools = new McpTools(this, "McpTools", {
        ...lambdaSettings,
        namePrefix: config.namePrefix,
        kmsKeyArn: this.securityFoundation.dataKey.attrArn,
        approvalsTableName: this.hitl.approvalsTableName,
        approvalsTableArn: this.hitl.approvalsTable.attrArn,
        enableAdversarialFixtures: config.enableAdversarialFixtures,
        // The claim compliance check (policy-auditor___check_claim_compliance) applies this guardrail behind the Gateway.
        guardrailArn: this.guardrailsAr.guardrail.attrGuardrailArn,
        guardrailVersion: this.guardrailsAr.guardrailVersion.attrVersion,
        // The guardrail's cross-Region profile and Automated Reasoning policy, which ApplyGuardrail also checks.
        guardrailProfileId: this.guardrailsAr.guardrailProfileId,
        automatedReasoningPolicyVersionArn: this.guardrailsAr.automatedReasoningPolicyVersionArn,
      });
    }
    // EventBridge receives "AWS API Call via CloudTrail" events only while a trail logs management events. Without one the
    // policy-change alert never fires (first live run). A warning, because the account may already have a trail.
    // Mirrors the check policy_change_alert_needs_a_trail in infra/terraform/main.tf.
    if (config.alertOnPolicyChanges && !config.createAuditTrail) {
      Annotations.of(this).addWarningV2("shield:policy-change-alert-needs-a-trail", "alertOnPolicyChanges needs a CloudTrail trail with management events in this account. Set createAuditTrail, or make sure a trail you already have is logging.");
    }
    if (config.createAuditTrail) {
      this.auditTrail = new AuditTrail(this, "AuditTrail", {
        namePrefix: config.namePrefix,
        retentionDays: config.auditRetentionDays,
        keyDeletionWindowDays: config.kmsDeletionWindowDays,
        objectLockMode: config.auditObjectLockMode,
        bypassPrincipalArns: config.auditBypassPrincipalArns,
        dataEventResourceTypes: config.auditDataEventResourceTypes,
      });
    }
    if (config.createGdprErasure) {
      if (!this.lambdas) throw new Error("createGdprErasure needs createLambdas: it erases from the memory guard tables.");
      this.gdprErasure = new GdprErasure(this, "GdprErasure", {
        ...lambdaSettings,
        namePrefix: config.namePrefix,
        kmsKeyArn: this.securityFoundation.dataKey.attrArn,
        memoryId: this.memoryS3Vectors.memory.attrMemoryId,
        memoryArn: this.memoryS3Vectors.memory.attrMemoryArn,
        baselineTableName: this.lambdas.baselineTable.ref,
        baselineTableArn: this.lambdas.baselineTable.attrArn,
        rateTableName: this.lambdas.rateTable.ref,
        rateTableArn: this.lambdas.rateTable.attrArn,
        approvalsTableName: this.hitl?.approvalsTableName,
        approvalsTableArn: this.hitl?.approvalsTable.attrArn,
        approvalsMode: config.erasureApprovalsMode,
      });
    }
    // One Gateway target for each tool schema the MCP tools Lambda serves, plus the targets given by hand.
    const generatedTargets = this.mcpTools
      ? Object.fromEntries(
          readdirSync(TOOL_SCHEMA_DIR)
            .filter((f) => f.endsWith(".json") && !PIN_ONLY_SCHEMAS.includes(f.slice(0, -5)))
            .sort()
            .map((f) => [f.slice(0, -5), { lambdaArn: this.mcpTools?.lambdaArn as string, toolSchemaFile: resolve(TOOL_SCHEMA_DIR, f), description: `Tools of ${f.slice(0, -5)} (MCP tools Lambda)` }]),
        )
      : {};

    this.gatewayPolicy = new GatewayPolicy(this, "GatewayPolicy", {
      namePrefix: config.namePrefix,
      forceDestroy: !config.deletionProtection,
      controls: this.controls,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      jwtDiscoveryUrl: this.securityFoundation.discoveryUrl,
      jwtAllowedClients: [this.securityFoundation.webClient.ref],
      requestInterceptorLambdaArn: this.lambdas?.requestInterceptor.functionArn ?? config.requestInterceptorLambdaArn,
      responseInterceptorLambdaArn: this.lambdas?.responseInterceptor.functionArn ?? config.responseInterceptorLambdaArn,
      mcpLambdaTargets: { ...generatedTargets, ...config.mcpLambdaTargets },
      hitlStateMachineArn: this.hitl ? this.hitl.stateMachineArn : config.hitlStateMachineArn === "" ? undefined : config.hitlStateMachineArn,
      createHttpGateway: config.createHttpGateway,
      memoryArn: this.memoryS3Vectors.memory.attrMemoryArn,
      runtimeTargets,
    });

    this.registryObs = new RegistryObs(this, "RegistryObs", {
      namePrefix: config.namePrefix,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      personaPrincipals: config.registryPersonaPrincipals,
      // The publisher needs the registry and the registry schedules the publisher: the ARN is resolved at synth time.
      publisherLambdaArn: config.createRegistryPublisher
        ? Lazy.string({ produce: () => this.registryPublisher?.functionArn ?? "" })
        : config.registryPublisherLambdaArn === "" ? undefined : config.registryPublisherLambdaArn,
    });
    if (config.createRegistryPublisher) {
      this.registryPublisher = new RegistryPublisher(this, "RegistryPublisher", {
        ...lambdaSettings,
        namePrefix: config.namePrefix,
        kmsKeyArn: this.securityFoundation.dataKey.attrArn,
        registryId: this.registryObs.registry.attrRegistryId,
        registryArn: this.registryObs.registry.attrRegistryArn,
        cardSigningKeyArn: this.securityFoundation.cardSigningKey.attrArn,
        manifestKid: config.registryManifestKid,
        cloudfrontDistributionId: config.registryCloudfrontDistributionId === "" ? undefined : config.registryCloudfrontDistributionId,
      });
    }

    if (config.createCanary) {
      this.canary = new Canary(this, "Canary", {
        namePrefix: config.namePrefix,
        gatewayUrl: this.gatewayPolicy.mcpGateway.attrGatewayUrl,
        alarmTopicArn: this.securityFoundation.alertsTopic.ref,
        kmsKeyArn: this.securityFoundation.dataKey.attrArn,
        scheduleMinutes: config.canaryScheduleMinutes,
        latencyMs: config.canaryLatencyMs,
        successThresholdPct: config.canarySuccessThresholdPct,
      });
    }

    if (config.createSlo) {
      const prefix = config.namePrefix;
      this.slo = new Slo(this, "Slo", {
        namePrefix: prefix,
        gatewayArn: this.gatewayPolicy.mcpGateway.attrGatewayArn,
        alarmTopicArn: this.securityFoundation.alertsTopic.ref,
        // The names are fixed by the constructs that create the functions.
        functionNames: [
          ...(config.createLambdas ? [`${prefix}-request-pipeline`, `${prefix}-response-pii-scrubber`, `${prefix}-tenant-claim`] : []),
          ...(config.createMcpTools ? [`${prefix}-mcp-tools`] : []),
          ...(config.createHitl ? [`${prefix}-hitl-register`, `${prefix}-hitl-callback`] : []),
          ...(config.createRegistryPublisher ? [`${prefix}-registry-publisher`] : []),
          ...(config.createGdprErasure ? [`${prefix}-gdpr-erasure`] : []),
        ],
        includeHitl: this.hitl !== undefined,
        stateMachineArn: this.hitl?.stateMachineArn,
        approvalApiId: this.hitl?.api.ref,
        availabilityTargetPct: config.sloAvailabilityTargetPct,
        latencySloMs: config.sloLatencyMs,
        includeAgentcoreLayers: config.sloIncludeAgentcoreLayers,
        alarmOnNoTraffic: config.sloAlarmOnNoTraffic,
        noTrafficMinutes: config.sloNoTrafficMinutes,
        policyEngineId: this.gatewayPolicy.policyEngine.attrPolicyEngineId,
        driftAlarmName: `${prefix}-drift-detected`,
      });
    }

    if (config.approvedMcpServicePrincipal !== "") {
      this.orgScps = new OrgScps(this, "OrgScps", {
        namePrefix: config.namePrefix,
        controls: this.controls,
        approvedMcpServicePrincipal: config.approvedMcpServicePrincipal,
        targetIds: config.orgTargetIds,
        policyAdminPrincipalArn: config.policyAdminPrincipalArn,
      });
    }
  }
}
