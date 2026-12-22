// Amazon Bedrock Guardrail (control-library/guardrails/bedrock-guardrail-config.json) and the Automated
// Reasoning policy (control-library/automated-reasoning/refund-compliance-rules.json). Mirrors
// infra/terraform/modules/guardrails-ar.
//
// - The Guardrail references an immutable Automated Reasoning policy version.
// - AR rule ids must be 12 characters matching [A-Z][0-9A-Z]{11}. The control file uses readable ids, so
//   each id is mapped to "R" + the first 11 hex characters of SHA-256(id), uppercased. Terraform uses the
//   same mapping (see verify_parity.py).
// - AR checks return findings and never block content; the caller (the Supervisor) must act on them.
import { createHash } from "node:crypto";
import { Aws, Stack, Token, aws_bedrock as bedrock } from "aws-cdk-lib";
import { Construct } from "constructs";
import type { ControlLibrary } from "./control-renderer.js";

/** Regions where Automated Reasoning checks are available (same list as the Terraform module). */
export const AR_REGIONS = ["us-east-1", "us-west-2", "us-east-2", "eu-central-1", "eu-west-3", "eu-west-1", "ap-southeast-2"] as const;

export function arRuleId(id: string): string {
  return `R${createHash("sha256").update(id).digest("hex").slice(0, 11).toUpperCase()}`;
}

export interface GuardrailsArProps {
  readonly namePrefix: string;
  readonly controls: ControlLibrary;
  readonly kmsKeyArn: string;
  /** Create the Automated Reasoning policy and attach it to the Guardrail. Default true. */
  readonly createAutomatedReasoningPolicy?: boolean;
  readonly automatedReasoningConfidenceThreshold?: number;
}

interface GuardrailFile {
  name: string;
  description: string;
  blockedInputMessaging: string;
  blockedOutputsMessaging: string;
  contentPolicyConfig?: { filtersConfig?: Array<{ type: string; inputStrength: string; outputStrength: string }> };
  sensitiveInformationPolicyConfig?: {
    piiEntitiesConfig?: Array<{ type: string; action: string; inputEnabled?: boolean; outputEnabled?: boolean }>;
    regexesConfig?: Array<{
      name: string;
      description?: string;
      pattern: string;
      action: string;
      inputAction?: string;
      outputAction?: string;
      inputEnabled?: boolean;
      outputEnabled?: boolean;
    }>;
  };
}

interface ArFile {
  version: string;
  description: string;
  variables: Array<{ name: string; type: string; description: string }>;
  rules: Array<{ id: string; expression: string }>;
}

export class GuardrailsAr extends Construct {
  readonly guardrail: bedrock.CfnGuardrail;
  readonly guardrailVersion: bedrock.CfnGuardrailVersion;
  readonly automatedReasoningPolicy?: bedrock.CfnAutomatedReasoningPolicy;
  /** Versioned Automated Reasoning policy ARN of the Guardrail, or undefined. */
  readonly automatedReasoningPolicyVersionArn?: string;
  /** Cross-Region guardrail profile of the Guardrail (with Automated Reasoning), or undefined. */
  readonly guardrailProfileId?: string;
  readonly ruleIds: Readonly<Record<string, string>>;

  constructor(scope: Construct, id: string, props: GuardrailsArProps) {
    super(scope, id);
    const withAr = props.createAutomatedReasoningPolicy ?? true;
    const guardrailFile = JSON.parse(props.controls.render("bedrock-guardrail-config").text) as GuardrailFile;
    const arFile = JSON.parse(props.controls.render("refund-compliance-rules").text) as ArFile;

    const ruleIds = Object.fromEntries(arFile.rules.map((r) => [r.id, arRuleId(r.id)]));
    if (new Set(Object.values(ruleIds)).size !== Object.keys(ruleIds).length) {
      throw new Error("Two Automated Reasoning rule ids map to the same service id.");
    }
    this.ruleIds = ruleIds;

    let policyVersionArn: string | undefined;
    if (withAr) {
      const region = Stack.of(this).region;
      if (!Token.isUnresolved(region) && !(AR_REGIONS as readonly string[]).includes(region)) {
        throw new Error(`Automated Reasoning checks are available in ${AR_REGIONS.join(", ")} only.`);
      }
      this.automatedReasoningPolicy = new bedrock.CfnAutomatedReasoningPolicy(this, "RefundCompliance", {
        name: `${props.namePrefix}-refund-compliance`,
        description: arFile.description,
        kmsKeyId: props.kmsKeyArn,
        policyDefinition: {
          version: arFile.version,
          types: [],
          variables: arFile.variables.map((v) => ({ name: v.name, type: v.type, description: v.description })),
          rules: arFile.rules.map((r) => ({ id: ruleIds[r.id] as string, expression: r.expression })),
        },
      });
      const arVersion = new bedrock.CfnAutomatedReasoningPolicyVersion(this, "RefundComplianceVersion", {
        policyArn: this.automatedReasoningPolicy.attrPolicyArn,
        lastUpdatedDefinitionHash: this.automatedReasoningPolicy.attrDefinitionHash,
      });
      policyVersionArn = `${this.automatedReasoningPolicy.attrPolicyArn}:${arVersion.attrVersion}`;
      this.automatedReasoningPolicyVersionArn = policyVersionArn;
      this.guardrailProfileId = guardrailProfileId(region);
    }

    const filters = guardrailFile.contentPolicyConfig?.filtersConfig ?? [];
    const pii = guardrailFile.sensitiveInformationPolicyConfig?.piiEntitiesConfig ?? [];
    const regexes = guardrailFile.sensitiveInformationPolicyConfig?.regexesConfig ?? [];
    this.guardrail = new bedrock.CfnGuardrail(this, "Guardrail", {
      name: guardrailFile.name,
      description: guardrailFile.description,
      blockedInputMessaging: guardrailFile.blockedInputMessaging,
      blockedOutputsMessaging: guardrailFile.blockedOutputsMessaging,
      kmsKeyArn: props.kmsKeyArn,
      contentPolicyConfig: {
        filtersConfig: filters.map((f) => ({ type: f.type, inputStrength: f.inputStrength, outputStrength: f.outputStrength })),
      },
      sensitiveInformationPolicyConfig: {
        piiEntitiesConfig: pii.map((p) => ({ type: p.type, action: p.action, inputEnabled: p.inputEnabled, outputEnabled: p.outputEnabled })),
        regexesConfig: regexes.map((r) => ({
          name: r.name,
          description: r.description,
          pattern: r.pattern,
          action: r.action,
          inputAction: r.inputAction,
          outputAction: r.outputAction,
          inputEnabled: r.inputEnabled,
          outputEnabled: r.outputEnabled,
        })),
      },
      ...(policyVersionArn
        ? {
            automatedReasoningPolicyConfig: {
              policies: [policyVersionArn],
              confidenceThreshold: props.automatedReasoningConfidenceThreshold ?? 1,
            },
            // A guardrail with Automated Reasoning needs a cross-Region guardrail profile (first live apply, 2026-12).
            crossRegionConfig: { guardrailProfileArn: `arn:${Aws.PARTITION}:bedrock:${Aws.REGION}:${Aws.ACCOUNT_ID}:guardrail-profile/${guardrailProfileId(Stack.of(this).region)}` },
          }
        : {}),
    });

    // A numbered, immutable Guardrail version for the agents to pin.
    const digest = createHash("sha256")
      .update(props.controls.render("bedrock-guardrail-config").text + props.controls.render("refund-compliance-rules").text)
      .digest("hex")
      .slice(0, 12);
    this.guardrailVersion = new bedrock.CfnGuardrailVersion(this, "GuardrailVersion", {
      guardrailIdentifier: this.guardrail.attrGuardrailArn,
      description: `AgentCore Shield control-library ${digest}`,
    });
  }
}

/** Guardrail profile of the geography of ``region`` (Bedrock user guide, cross-Region guardrail inference). */
export function guardrailProfileId(region: string): string {
  if (region.startsWith("eu-")) return "eu.guardrail.v1:0";
  if (region === "ap-southeast-2") return "au.guardrail.v1:0";
  return "us.guardrail.v1:0";
}
