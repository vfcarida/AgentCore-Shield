// AWS Agent Registry with manual approval, the four IAM personas of spec 05, and the EventBridge schedule that
// runs the registry publisher (tools/registry-publisher). Mirrors infra/terraform/modules/registry-obs.
//
// The persona policies come from the same personas.json as Terraform (a copy of scripts/registry_governance.py
// _ACTIONS and _DENIED); verify_parity.py fails if that file and the script differ.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Stack, Token, aws_agentregistry as agentregistry, aws_events as events, aws_iam as iam, aws_lambda as lambda } from "aws-cdk-lib";
import { Construct } from "constructs";

export const PERSONAS_FILE = join(__dirname, "..", "..", "terraform", "modules", "registry-obs", "personas.json");
const PERSONAS = ["Admin", "Publisher", "Curator", "Consumer"] as const;
const PRINCIPAL = /^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)\/.+$/;
const LAMBDA_ARN = /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:[0-9]{12}:function:[A-Za-z0-9_-]+(:[A-Za-z0-9_$-]+)?$/;

export interface RegistryObsProps {
  readonly namePrefix: string;
  readonly kmsKeyArn: string;
  /** Principals per persona (Admin, Publisher, Curator, Consumer). A principal holds one persona only. */
  readonly personaPrincipals?: Readonly<Record<string, readonly string[]>>;
  /** ARN of the deployed registry publisher Lambda. Undefined skips the schedule. */
  readonly publisherLambdaArn?: string;
  readonly publisherSchedule?: string;
  readonly personasFile?: string;
}

interface Personas { personas: Record<string, { allow: string[]; deny: string[] }> }

export class RegistryObs extends Construct {
  readonly registry: agentregistry.CfnRegistry;
  readonly personaRoles: ReadonlyMap<string, iam.CfnRole>;
  readonly publisherRule?: events.CfnRule;

  constructor(scope: Construct, id: string, props: RegistryObsProps) {
    super(scope, id);
    const stack = Stack.of(this);
    const { account, region, partition } = stack;
    const principals = props.personaPrincipals ?? {};

    for (const key of Object.keys(principals)) {
      if (!(PERSONAS as readonly string[]).includes(key)) throw new Error("Persona keys must be Admin, Publisher, Curator, or Consumer.");
    }
    const all = Object.values(principals).flat();
    if (all.some((p) => !PRINCIPAL.test(p))) throw new Error("Persona principals must be IAM role or user ARNs (no account roots, no wildcards).");
    if (new Set(all).size !== all.length) throw new Error("A principal may hold only one persona; separation of duties is the point of the personas.");
    if (props.publisherLambdaArn !== undefined && !Token.isUnresolved(props.publisherLambdaArn) && !LAMBDA_ARN.test(props.publisherLambdaArn)) throw new Error("publisherLambdaArn must be a Lambda function ARN.");

    const personas = (JSON.parse(readFileSync(props.personasFile ?? PERSONAS_FILE, "utf-8")) as Personas).personas;

    this.registry = new agentregistry.CfnRegistry(this, "Registry", {
      name: `${props.namePrefix}-registry`,
      description: "AgentCore Shield MCP servers, A2A agents, and skills. Records need a Curator approval.",
      authorizerType: "AWS_IAM",
      // Empty rules: every submitted record waits for a Curator.
      approvalConfiguration: { autoApprovalRules: [] },
      encryptionConfiguration: { kmsKeyArn: props.kmsKeyArn },
    });
    const registryArn = this.registry.attrRegistryArn;

    const roles = new Map<string, iam.CfnRole>();
    for (const [persona, who] of Object.entries(principals)) {
      const spec = personas[persona];
      if (!spec) throw new Error(`personas.json has no entry for ${persona}.`);
      roles.set(persona, new iam.CfnRole(this, `Persona-${persona}`, {
        roleName: `${props.namePrefix}-registry-${persona.toLowerCase()}`,
        assumeRolePolicyDocument: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Principal: { AWS: [...who] }, Action: "sts:AssumeRole" }] },
        policies: [{
          policyName: `registry-${persona.toLowerCase()}`,
          policyDocument: {
            Version: "2012-10-17",
            Statement: [
              {
                Sid: `${persona}Allow`, Effect: "Allow", Action: spec.allow,
                // Same scope as registry_governance.persona_policy: this registry and its records; Admin also needs the
                // account scope because CreateRegistry has no registry ARN yet.
                Resource: [registryArn, `${registryArn}/record/*`, ...(persona === "Admin" ? [`arn:${partition}:agent-registry:${region}:${account}:*`] : [])],
              },
              { Sid: `${persona}DenyOtherDuties`, Effect: "Deny", Action: spec.deny, Resource: "*" },
            ],
          },
        }],
      }));
    }
    this.personaRoles = roles;

    // Registry publisher: rebuilds and signs the manifest on a schedule. The Lambda comes from the registry-publisher
    // construct (createRegistryPublisher) or from one you deployed yourself; this construct wires the trigger.
    if (props.publisherLambdaArn !== undefined) {
      this.publisherRule = new events.CfnRule(this, "PublisherRule", {
        name: `${props.namePrefix}-registry-publisher`,
        description: "Run the AgentCore Shield registry publisher.",
        scheduleExpression: props.publisherSchedule ?? "rate(15 minutes)",
        state: "ENABLED",
        targets: [{ id: "registry-publisher", arn: props.publisherLambdaArn, retryPolicy: { maximumRetryAttempts: 2, maximumEventAgeInSeconds: 3600 } }],
      });
      new lambda.CfnPermission(this, "PublisherPermission", {
        action: "lambda:InvokeFunction",
        functionName: props.publisherLambdaArn,
        principal: "events.amazonaws.com",
        sourceArn: this.publisherRule.attrArn,
      });
    }
  }
}
