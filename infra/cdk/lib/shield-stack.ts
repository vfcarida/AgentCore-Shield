// AgentCore Shield on CDK. One stack, one construct per Terraform module, so the deployed result matches
// infra/terraform (steering 10-iac-parity-cdk-tf). Controls come only from control-library/.
import { resolve } from "node:path";
import { Lazy, Stack, type StackProps, Tags } from "aws-cdk-lib";
import type { Construct } from "constructs";
import type { ShieldConfig } from "./config.js";
import { ControlLibrary } from "./control-renderer.js";
import { GatewayPolicy } from "./gateway-policy.js";
import { GuardrailsAr } from "./guardrails-ar.js";
import { IdentityObo } from "./identity-obo.js";
import { Lambdas } from "./lambdas.js";
import { MemoryS3Vectors } from "./memory-s3vectors.js";
import { OrgScps } from "./org-scps.js";
import { RegistryObs } from "./registry-obs.js";
import { RuntimeV2 } from "./runtime-v2.js";
import { SecurityFoundation } from "./security-foundation.js";

export const CONTROL_LIBRARY_DIR = resolve(__dirname, "..", "..", "..", "control-library");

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
      cognitoDeletionProtection: config.cognitoDeletionProtection,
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
      guardrailArn: this.guardrailsAr.guardrail.attrGuardrailArn,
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

    // The interceptors are created before the Gateway that calls them, so the request interceptor finds the
    // Gateway by name (`<prefix>-mcp`).
    if (config.createLambdas) {
      this.lambdas = new Lambdas(this, "Lambdas", {
        namePrefix: config.namePrefix,
        packageDir: config.lambdaPackageDir === "" ? resolve(CONTROL_LIBRARY_DIR, "..", "dist", "lambdas") : config.lambdaPackageDir,
        kmsKeyArn: this.securityFoundation.dataKey.attrArn,
        alertTopicArn: this.securityFoundation.alertsTopic.ref,
        gatewayName: `${config.namePrefix}-mcp`,
        architecture: config.lambdaArchitecture,
        adotLayerArn: config.adotLayerArn === "" ? undefined : config.adotLayerArn,
        adotSamplingRatio: config.adotSamplingRatio,
      });
    }

    this.gatewayPolicy = new GatewayPolicy(this, "GatewayPolicy", {
      namePrefix: config.namePrefix,
      controls: this.controls,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      jwtDiscoveryUrl: this.securityFoundation.discoveryUrl,
      jwtAllowedClients: [this.securityFoundation.webClient.ref],
      requestInterceptorLambdaArn: this.lambdas?.requestInterceptor.functionArn ?? config.requestInterceptorLambdaArn,
      responseInterceptorLambdaArn: this.lambdas?.responseInterceptor.functionArn ?? config.responseInterceptorLambdaArn,
      mcpLambdaTargets: config.mcpLambdaTargets,
      hitlStateMachineArn: config.hitlStateMachineArn === "" ? undefined : config.hitlStateMachineArn,
      createHttpGateway: config.createHttpGateway,
      memoryArn: this.memoryS3Vectors.memory.attrMemoryArn,
      runtimeTargets,
    });

    this.registryObs = new RegistryObs(this, "RegistryObs", {
      namePrefix: config.namePrefix,
      kmsKeyArn: this.securityFoundation.dataKey.attrArn,
      personaPrincipals: config.registryPersonaPrincipals,
      publisherLambdaArn: config.registryPublisherLambdaArn === "" ? undefined : config.registryPublisherLambdaArn,
    });

    if (config.approvedMcpServicePrincipal !== "") {
      this.orgScps = new OrgScps(this, "OrgScps", {
        namePrefix: config.namePrefix,
        controls: this.controls,
        approvedMcpServicePrincipal: config.approvedMcpServicePrincipal,
        targetIds: config.orgTargetIds,
      });
    }
  }
}
