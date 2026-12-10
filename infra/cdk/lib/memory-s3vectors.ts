// AgentCore Memory (episodic incident memory with the custom tenantid namespace key), the S3 Vectors bucket
// and index for RAG, and the control-library resource policy that limits Memory data to the Gateway. Mirrors
// infra/terraform/modules/memory-s3vectors.
//
// Differences from the Terraform module, both forced by the service interfaces:
// - Strategies are declared inline on the Memory. Terraform creates them one at a time with a delay, to avoid
//   concurrent-update errors that CloudFormation does not have.
// - CloudFormation has no property for the S3 Vectors index mode, and Terraform sets it with the AWS CLI during
//   apply. Here nothing sets it: scripts/seed_s3_vectors.py checks the mode with GetIndex and calls
//   UpdateIndexMode if it is not ENHANCED.
import { aws_bedrockagentcore as agentcore, aws_s3vectors as s3vectors } from "aws-cdk-lib";
import { Construct } from "constructs";
import type { ControlLibrary } from "./control-renderer.js";

export interface NamespaceKey {
  readonly key: string;
  readonly regexPattern: string;
}

export interface MemoryStrategy {
  readonly type: "SEMANTIC" | "SUMMARIZATION" | "USER_PREFERENCE" | "EPISODIC" | "CUSTOM";
  readonly description?: string;
  readonly namespaceTemplates: readonly string[];
  readonly reflectionNamespaceTemplates?: readonly string[];
}

export interface MemoryS3VectorsProps {
  readonly namePrefix: string;
  readonly controls: ControlLibrary;
  readonly kmsKeyArn: string;
  readonly memoryDescription?: string;
  readonly eventExpiryDays?: number;
  readonly memoryExecutionRoleArn?: string;
  readonly namespaceKeys?: readonly NamespaceKey[];
  readonly strategies?: Readonly<Record<string, MemoryStrategy>>;
  /** Attach the control-library resource policy that limits Memory data access to the Gateway. Default true. */
  readonly attachGatewayOnlyPolicy?: boolean;
  /** The Gateway that hosts the Memory connector (the HTTP Gateway) and its execution role. */
  readonly memoryGatewayArn?: string;
  readonly memoryGatewayRoleArn?: string;
  readonly vectorBucketName: string;
  readonly vectorIndexName?: string;
  readonly nonFilterableMetadataKeys?: readonly string[];
  readonly vectorReaderRoleArns?: readonly string[];
  /** At least one is required. */
  readonly vectorWriterRoleArns: readonly string[];
}

export const DEFAULT_NAMESPACE_KEYS: readonly NamespaceKey[] = [{ key: "tenantid", regexPattern: "^[a-z0-9][a-z0-9-]{0,62}$" }];
export const DEFAULT_STRATEGIES: Readonly<Record<string, MemoryStrategy>> = {
  episodic: {
    type: "EPISODIC",
    description: "Incident episodes per tenant, actor, and session",
    namespaceTemplates: ["/tenants/{tenantid}/actors/{actorId}/incidents/{sessionId}/"],
    reflectionNamespaceTemplates: ["/tenants/{tenantid}/actors/{actorId}/"],
  },
};

export class MemoryS3Vectors extends Construct {
  readonly memory: agentcore.CfnMemory;
  readonly vectorBucket: s3vectors.CfnVectorBucket;
  readonly vectorIndex: s3vectors.CfnIndex;
  readonly resourcePolicy?: agentcore.CfnResourcePolicy;

  constructor(scope: Construct, id: string, props: MemoryS3VectorsProps) {
    super(scope, id);
    const strategies = props.strategies ?? DEFAULT_STRATEGIES;
    const namespaceKeys = props.namespaceKeys ?? DEFAULT_NAMESPACE_KEYS;
    const expiry = props.eventExpiryDays ?? 30;
    const attach = props.attachGatewayOnlyPolicy ?? true;

    // ---- input checks (the Terraform variable validations) -------------------------------------------
    if (!Number.isInteger(expiry) || expiry < 7 || expiry > 365) throw new Error("eventExpiryDays must be a whole number from 7 to 365.");
    for (const k of namespaceKeys) {
      if (!/^[a-z][a-z0-9]*$/.test(k.key) || k.regexPattern.length < 1 || k.regexPattern.length > 64) {
        throw new Error("Namespace keys must match [a-z][a-z0-9]* (the service lowercases keys) and patterns must be 1 to 64 characters.");
      }
    }
    if (Object.keys(strategies).length > 6) throw new Error("A Memory holds at most 6 strategies.");
    for (const s of Object.values(strategies)) {
      for (const t of [...s.namespaceTemplates, ...(s.reflectionNamespaceTemplates ?? [])]) {
        if (!t.startsWith("/") || !t.endsWith("/")) throw new Error("Namespace templates must start and end with / (docs/PROJECT_CONTEXT.md).");
      }
      for (const r of s.reflectionNamespaceTemplates ?? []) {
        if (!s.namespaceTemplates.some((e) => e.startsWith(r))) throw new Error("Each reflection namespace must be a prefix of an episodes namespace (spec 05).");
      }
      if (!["SEMANTIC", "SUMMARIZATION", "USER_PREFERENCE", "EPISODIC", "CUSTOM"].includes(s.type)) {
        throw new Error("Strategy type must be SEMANTIC, SUMMARIZATION, USER_PREFERENCE, EPISODIC, or CUSTOM.");
      }
      if (s.type === "CUSTOM") throw new Error("CUSTOM strategies need model settings that this stack does not take; use a built-in type.");
    }
    if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(props.vectorBucketName)) throw new Error("vectorBucketName must be 3 to 63 characters of lowercase letters, digits and hyphens.");
    if (props.vectorWriterRoleArns.length === 0) throw new Error("At least one vector writer role is required.");
    if (attach && (props.memoryGatewayArn === undefined || props.memoryGatewayRoleArn === undefined)) {
      throw new Error("memoryGatewayArn and memoryGatewayRoleArn are required when attachGatewayOnlyPolicy is true.");
    }

    // ---- Memory --------------------------------------------------------------------------------------
    const memoryName = `${props.namePrefix}_memory`.replaceAll("-", "_");
    const strategyProperty = (key: string, s: MemoryStrategy): agentcore.CfnMemory.MemoryStrategyProperty => {
      const common = { name: `${memoryName}_${key}`.replaceAll("-", "_"), description: s.description, namespaceTemplates: [...s.namespaceTemplates] };
      switch (s.type) {
        case "EPISODIC":
          return {
            episodicMemoryStrategy: {
              ...common,
              // The reflections namespace must be a prefix of the episodes namespace (spec 05).
              ...((s.reflectionNamespaceTemplates ?? []).length > 0 ? { reflectionConfiguration: { namespaceTemplates: [...(s.reflectionNamespaceTemplates ?? [])] } } : {}),
            },
          };
        case "SEMANTIC":
          return { semanticMemoryStrategy: common };
        case "SUMMARIZATION":
          return { summaryMemoryStrategy: common };
        default:
          return { userPreferenceMemoryStrategy: common };
      }
    };
    // Strategies in a fixed order (by key), as in the Terraform module.
    const ordered = Object.keys(strategies).sort();
    this.memory = new agentcore.CfnMemory(this, "Memory", {
      name: memoryName,
      description: props.memoryDescription ?? "AgentCore Shield episodic incident memory",
      eventExpiryDuration: expiry,
      encryptionKeyArn: props.kmsKeyArn,
      memoryExecutionRoleArn: props.memoryExecutionRoleArn,
      namespaceKeys: namespaceKeys.map((k) => ({ key: k.key, validation: { regexPattern: k.regexPattern } })),
      memoryStrategies: ordered.map((key) => strategyProperty(key, strategies[key] as MemoryStrategy)),
    });

    // Gateway-only access (catalog artifact memory-gateway-only-resource-policy). The memory_arn token is this
    // Memory; the gateway tokens are the Gateway that hosts the Memory connector.
    if (attach) {
      const rendered = props.controls.render("memory-gateway-only-resource-policy", {
        gateway_arn: props.memoryGatewayArn as string,
        gateway_execution_role_arn: props.memoryGatewayRoleArn as string,
        memory_arn: this.memory.attrMemoryArn,
      });
      this.resourcePolicy = new agentcore.CfnResourcePolicy(this, "MemoryResourcePolicy", {
        resourceArn: this.memory.attrMemoryArn,
        policy: JSON.stringify(JSON.parse(rendered.text)),
      });
    }

    // ---- S3 Vectors ----------------------------------------------------------------------------------
    // ENHANCED index, float32, 1024 dimensions, cosine distance (docs/PROJECT_CONTEXT.md section 1; spec 05).
    this.vectorBucket = new s3vectors.CfnVectorBucket(this, "VectorBucket", {
      vectorBucketName: props.vectorBucketName,
      // Encryption cannot change after creation. S3 Vectors needs the full key ARN.
      encryptionConfiguration: { sseType: "aws:kms", kmsKeyArn: props.kmsKeyArn },
    });
    this.vectorIndex = new s3vectors.CfnIndex(this, "VectorIndex", {
      vectorBucketName: props.vectorBucketName,
      indexName: props.vectorIndexName ?? "shield-rag",
      dataType: "float32",
      dimension: 1024,
      distanceMetric: "cosine",
      // Must match NON_FILTERABLE_KEYS in strands_agentcore_shield/s3_vectors_rag.py.
      metadataConfiguration: { nonFilterableMetadataKeys: [...(props.nonFilterableMetadataKeys ?? ["text", "sourceUri"])] },
    });
    this.vectorIndex.addResourceDependency(this.vectorBucket);

    // Vector data is readable only by the reader and writer roles and writable only by the writer roles. Bucket
    // and index management is not restricted here.
    const readers = [...(props.vectorReaderRoleArns ?? []), ...props.vectorWriterRoleArns];
    const resources = [this.vectorBucket.attrVectorBucketArn, `${this.vectorBucket.attrVectorBucketArn}/index/*`];
    new s3vectors.CfnVectorBucketPolicy(this, "VectorBucketPolicy", {
      vectorBucketArn: this.vectorBucket.attrVectorBucketArn,
      policy: {
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "DenyReadsOutsideAllowedRoles", Effect: "Deny", Principal: "*",
            Action: ["s3vectors:GetVectors", "s3vectors:QueryVectors", "s3vectors:ListVectors"],
            Resource: resources, Condition: { ArnNotLike: { "aws:PrincipalArn": readers } },
          },
          {
            Sid: "DenyWritesOutsideWriterRoles", Effect: "Deny", Principal: "*",
            Action: ["s3vectors:PutVectors", "s3vectors:DeleteVectors"],
            Resource: resources, Condition: { ArnNotLike: { "aws:PrincipalArn": [...props.vectorWriterRoleArns] } },
          },
        ],
      },
    });
  }
}
