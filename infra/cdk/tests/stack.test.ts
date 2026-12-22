import { readFileSync } from "node:fs";
import { join } from "node:path";
import { App } from "aws-cdk-lib";
import { Annotations, Match, Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../lib/config.js";
import { arRuleId } from "../lib/guardrails-ar.js";
import { ShieldStack } from "../lib/shield-stack.js";

function synth(settings: unknown = undefined, region = "us-east-1"): Template {
  const app = new App();
  const stack = new ShieldStack(app, "test", { config: loadConfig(settings), env: { account: "111122223333", region } });
  return Template.fromStack(stack);
}

describe("security foundation", () => {
  const t = synth({ alertEmails: ["ops@example.com"] });
  it("alerts on Gateway and policy changes, as in Terraform, and can be turned off", () => {
    t.hasResourceProperties("AWS::Events::Rule", {
      Name: "shield-policy-changes",
      EventPattern: { "detail-type": ["AWS API Call via CloudTrail"], detail: { eventSource: ["bedrock-agentcore.amazonaws.com"], eventName: Match.arrayWith(["UpdateGateway"]) } },
      Targets: [Match.objectLike({ Id: "alerts-topic" })],
    });
    expect(JSON.stringify(t.toJSON())).toContain("PolicyChangeRulePublishes");
    synth({ alertOnPolicyChanges: false }).resourcePropertiesCountIs("AWS::Events::Rule", { Name: "shield-policy-changes" }, 0);
  });

  it("warns that the policy-change alert needs a CloudTrail trail, as the Terraform check does", () => {
    const warnings = (settings: unknown) => {
      const stack = new ShieldStack(new App(), "w", { config: loadConfig(settings), env: { account: "111122223333", region: "us-east-1" } });
      return Annotations.fromStack(stack).findWarning("*", Match.stringLikeRegexp("needs a CloudTrail trail"));
    };
    expect(warnings(undefined)).toHaveLength(1);
    expect(warnings({ alertOnPolicyChanges: false })).toHaveLength(0);
  });

  it("has a data key that rotates yearly and an ES256 signing key that does not rotate", () => {
    t.hasResourceProperties("AWS::KMS::Key", { EnableKeyRotation: true, RotationPeriodInDays: 365, PendingWindowInDays: 30 });
    t.hasResourceProperties("AWS::KMS::Key", { KeyUsage: "SIGN_VERIFY", KeySpec: "ECC_NIST_P256", PendingWindowInDays: 30 });
    const keys = Object.values(t.findResources("AWS::KMS::Key"));
    expect(keys.filter((k) => (k as { Properties: { EnableKeyRotation?: boolean } }).Properties.EnableKeyRotation).length).toBe(1);
  });

  it("has a public PKCE client, no public sign-up, a 14-character password policy and TOTP MFA", () => {
    t.hasResourceProperties("AWS::Cognito::UserPoolClient", { GenerateSecret: false, AllowedOAuthFlows: ["code"], PreventUserExistenceErrors: "ENABLED" });
    t.hasResourceProperties("AWS::Cognito::UserPool", {
      AdminCreateUserConfig: { AllowAdminCreateUserOnly: true },
      Policies: { PasswordPolicy: Match.objectLike({ MinimumLength: 14, RequireLowercase: true, RequireUppercase: true, RequireNumbers: true, RequireSymbols: true }) },
      EnabledMfas: ["SOFTWARE_TOKEN_MFA"],
    });
  });

  it("requires MFA of every user by default, and lets the adopter leave it optional but not turn it off", () => {
    synth().hasResourceProperties("AWS::Cognito::UserPool", { MfaConfiguration: "ON", EnabledMfas: ["SOFTWARE_TOKEN_MFA"] });
    synth({ cognitoMfaConfiguration: "OPTIONAL" }).hasResourceProperties("AWS::Cognito::UserPool", { MfaConfiguration: "OPTIONAL" });
    expect(() => synth({ cognitoMfaConfiguration: "OFF" })).toThrow(/mfaConfiguration/);
  });

  it("defines every role scope the policies check and none of the three demo scopes", () => {
    const [server] = Object.values(t.findResources("AWS::Cognito::UserPoolResourceServer")) as Array<{ Properties: { Scopes: Array<{ ScopeName: string }> } }>;
    const names = server?.Properties.Scopes.map((s) => s.ScopeName) ?? [];
    for (const s of ["triage:read", "policy-audit:review", "memory-forensics:read", "memory-forensics:write", "finance:refund", "finance:disburse"]) expect(names).toContain(s);
    for (const s of ["public-issue:read", "private-repo:write", "customer-db:read"]) expect(names).not.toContain(s);
  });

  it("issues the three demo scopes only when asked, and nothing else changes", () => {
    const scopeNames = (tpl: Template): string[] => {
      const [server] = Object.values(tpl.findResources("AWS::Cognito::UserPoolResourceServer")) as Array<{ Properties: { Scopes: Array<{ ScopeName: string }> } }>;
      return (server?.Properties.Scopes.map((s) => s.ScopeName) ?? []).sort();
    };
    const on = synth({ enableDemoScopes: true });
    expect(scopeNames(on)).toEqual([...scopeNames(t), "customer-db:read", "private-repo:write", "public-issue:read"].sort());
    const [client] = Object.values(on.findResources("AWS::Cognito::UserPoolClient")) as Array<{ Properties: { AllowedOAuthScopes: unknown[] } }>;
    expect(JSON.stringify(client?.Properties.AllowedOAuthScopes)).toContain("customer-db:read");
  });  it("encrypts the alerts topic with the data key, denies insecure transport and subscribes the alert emails", () => {
    t.hasResourceProperties("AWS::SNS::Topic", { TopicName: "shield-alerts", KmsMasterKeyId: Match.anyValue() });
    t.hasResourceProperties("AWS::SNS::TopicPolicy", {
      PolicyDocument: { Statement: Match.arrayWith([Match.objectLike({ Sid: "DenyInsecureTransport", Effect: "Deny" })]) },
    });
    t.hasResourceProperties("AWS::SNS::Subscription", { Protocol: "email", Endpoint: "ops@example.com" });
  });

  it("creates the group of the people who may decide approvals", () => {
    t.hasResourceProperties("AWS::Cognito::UserPoolGroup", { GroupName: "approvers" });
  });

  it("raises one alarm for drift and one for a check that stopped reporting", () => {
    t.hasResourceProperties("AWS::CloudWatch::Alarm", {
      AlarmName: "shield-drift-detected", Namespace: "AgentCoreShield/Drift", MetricName: "DriftDetected", Statistic: "Maximum",
      Threshold: 1, ComparisonOperator: "GreaterThanOrEqualToThreshold", TreatMissingData: "notBreaching",
    });
    t.hasResourceProperties("AWS::CloudWatch::Alarm", {
      AlarmName: "shield-drift-check-missing", Statistic: "SampleCount", EvaluationPeriods: 2,
      ComparisonOperator: "LessThanThreshold", TreatMissingData: "breaching",
    });
    t.resourceCountIs("AWS::CloudWatch::Dashboard", 2); // drift and SLO
  });

  it("rejects an http callback URL", () => {
    expect(() => synth({ callbackUrls: ["http://localhost:3000/cb"] })).toThrow(/https/);
  });
});

describe("guardrails and Automated Reasoning", () => {
  const t = synth();

  it("maps each readable rule id to the same service id as the Terraform module", () => {
    const golden = JSON.parse(readFileSync(join(__dirname, "golden", "ar-rule-ids.json"), "utf-8")) as Record<string, string>;
    expect(Object.keys(golden).length).toBeGreaterThanOrEqual(3);
    for (const [id, expected] of Object.entries(golden)) {
      expect(arRuleId(id)).toBe(expected);
      expect(expected).toMatch(/^R[0-9A-F]{11}$/);
    }
    const [policy] = Object.values(t.findResources("AWS::Bedrock::AutomatedReasoningPolicy")) as Array<{ Properties: { PolicyDefinition: { Rules: Array<{ Id: string }> } } }>;
    expect(policy?.Properties.PolicyDefinition.Rules.map((r) => r.Id).sort()).toEqual(Object.values(golden).sort());
  });

  it("pins an AR policy version and a numbered guardrail version", () => {
    t.resourceCountIs("AWS::Bedrock::AutomatedReasoningPolicyVersion", 1);
    t.resourceCountIs("AWS::Bedrock::GuardrailVersion", 1);
    t.hasResourceProperties("AWS::Bedrock::Guardrail", { AutomatedReasoningPolicyConfig: Match.objectLike({ ConfidenceThreshold: 1 }) });
  });

  it("refuses Automated Reasoning in a Region without it, and can be turned off", () => {
    expect(() => synth(undefined, "sa-east-1")).toThrow(/Automated Reasoning/);
    const off = synth({ createAutomatedReasoningPolicy: false }, "sa-east-1");
    off.resourceCountIs("AWS::Bedrock::AutomatedReasoningPolicy", 0);
    off.hasResourceProperties("AWS::Bedrock::Guardrail", { AutomatedReasoningPolicyConfig: Match.absent() });
  });
});

describe("organization SCP", () => {
  it("is not created unless an approved principal is set", () => {
    synth().resourceCountIs("AWS::Organizations::Policy", 0);
  });

  it("denies other MCP service principals and attaches to the given targets", () => {
    const t = synth({ approvedMcpServicePrincipal: "aws-mcp.amazonaws.com", orgTargetIds: ["ou-abcd-12345678"] });
    t.hasResourceProperties("AWS::Organizations::Policy", { Type: "SERVICE_CONTROL_POLICY", TargetIds: ["ou-abcd-12345678"], Name: "shield-mcp-governance" });
    expect(JSON.stringify(t.toJSON())).toContain("aws-mcp.amazonaws.com");
  });

  it("adds the policy-mode guard only for a named admin principal", () => {
    expect(JSON.stringify(synth({ approvedMcpServicePrincipal: "aws-mcp.amazonaws.com" }).toJSON())).not.toContain("policy-mode-guard");
    const t = synth({ approvedMcpServicePrincipal: "aws-mcp.amazonaws.com", orgTargetIds: ["ou-abcd-12345678"], policyAdminPrincipalArn: "arn:aws:iam::*:role/shield-deployer" });
    const guard = Object.values(t.findResources("AWS::Organizations::Policy")).find((r) => (r as { Properties: { Name: string } }).Properties.Name === "shield-policy-mode-guard") as { Properties: { Content: { Statement: Array<{ Effect: string; Action: string[]; Condition: Record<string, Record<string, string>> }> }; TargetIds: string[] } };
    const statement = guard.Properties.Content.Statement[0];
    expect(statement?.Effect).toBe("Deny");
    expect(statement?.Action).toContain("bedrock-agentcore:UpdateGateway");
    expect(statement?.Condition["ArnNotLike"]?.["aws:PrincipalArn"]).toBe("arn:aws:iam::*:role/shield-deployer");
    expect(guard.Properties.TargetIds).toEqual(["ou-abcd-12345678"]);
    expect(() => synth({ approvedMcpServicePrincipal: "aws-mcp.amazonaws.com", policyAdminPrincipalArn: "*" })).toThrow(/IAM role or user ARN/);
  });
  it.each(["evil.com", "aws-mcp", "a b.amazonaws.com"])("rejects the principal %s", (principal) => {
    expect(() => synth({ approvedMcpServicePrincipal: principal })).toThrow(/service principal/);
  });

  it("rejects a malformed target id", () => {
    expect(() => synth({ approvedMcpServicePrincipal: "aws-mcp.amazonaws.com", orgTargetIds: ["not-a-target"] })).toThrow(/target/i);
  });
});

describe("settings", () => {
  it("refuses an unknown setting", () => {
    expect(() => loadConfig({ nope: 1 })).toThrow(/unknown setting/);
  });
});
