import { readFileSync } from "node:fs";
import { App, Stack } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../lib/config.js";
import { IdentityObo, type IdentityOboProps } from "../lib/identity-obo.js";
import { PERSONAS_FILE, RegistryObs, type RegistryObsProps } from "../lib/registry-obs.js";
import { RuntimeV2, type RuntimeSpec, type RuntimeV2Props } from "../lib/runtime-v2.js";
import { ShieldStack } from "../lib/shield-stack.js";

const KEY = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555";
const DISCOVERY = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example/.well-known/openid-configuration";
const DIGEST = `111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/supervisor-agui@sha256:${"0".repeat(64)}`;
const TAGGED = "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/triage-a2a:1.4.2";
const env = { account: "111122223333", region: "us-east-1" };

const supervisor: RuntimeSpec = { containerUri: DIGEST, serverProtocol: "AGUI", inboundAuth: "jwt", invokes: ["triage"] };
const triage: RuntimeSpec = { containerUri: TAGGED, serverProtocol: "A2A" };

function runtime(extra: Partial<RuntimeV2Props> = {}): Template {
  const stack = new Stack(new App(), "r", { env });
  new RuntimeV2(stack, "Runtime", {
    namePrefix: "shield", kmsKeyArn: KEY, jwtDiscoveryUrl: DISCOVERY, jwtAllowedClients: ["exampleclientid"],
    runtimes: { supervisor, triage },
    extraLogSources: { "gateway-mcp": { arn: "arn:aws:bedrock-agentcore:us-east-1:111122223333:gateway/shield-mcp-abc123", traces: true } },
    ...extra,
  });
  return Template.fromStack(stack);
}

type Resource = { Properties: Record<string, any> };
const all = (t: Template, type: string): Resource[] => Object.values(t.findResources(type)) as Resource[];

describe("runtimes", () => {
  const t = runtime();

  it("pins platform V2 and an 8 hour lifetime on every runtime, so nothing drifts after deploy", () => {
    const runtimes = all(t, "AWS::BedrockAgentCore::Runtime");
    expect(runtimes).toHaveLength(2);
    for (const r of runtimes) {
      expect(r.Properties.PlatformVersion).toBe("V2");
      expect(r.Properties.LifecycleConfiguration).toEqual({ IdleRuntimeSessionTimeout: 900, MaxLifetime: 28800 });
      expect(r.Properties.NetworkConfiguration).toEqual({ NetworkMode: "PUBLIC" });
    }
  });

  it("takes JWT for the Supervisor and SigV4 only for the A2A specialist", () => {
    t.hasResourceProperties("AWS::BedrockAgentCore::Runtime", { AgentRuntimeName: "shield_supervisor", ProtocolConfiguration: "AGUI", AuthorizerConfiguration: Match.objectLike({ CustomJWTAuthorizer: { DiscoveryUrl: DISCOVERY, AllowedClients: ["exampleclientid"] } }) });
    t.hasResourceProperties("AWS::BedrockAgentCore::Runtime", { AgentRuntimeName: "shield_triage", ProtocolConfiguration: "A2A", AuthorizerConfiguration: Match.absent() });
  });

  it("sets the SSM prefix that matches the ReadConfig scope of the role", () => {
    t.hasResourceProperties("AWS::BedrockAgentCore::Runtime", { AgentRuntimeName: "shield_triage", EnvironmentVariables: { SHIELD_SSM_PREFIX: "/agentcore-shield/triage" } });
    expect(JSON.stringify(t.toJSON())).toContain("parameter/agentcore-shield/triage/*");
  });

  it("runs in a VPC when one is given", () => {
    const vpc = runtime({ privateVpc: { subnetIds: ["subnet-1"], securityGroupIds: ["sg-1"] } });
    for (const r of all(vpc, "AWS::BedrockAgentCore::Runtime")) {
      expect(r.Properties.NetworkConfiguration).toEqual({ NetworkMode: "VPC", NetworkModeConfig: { Subnets: ["subnet-1"], SecurityGroups: ["sg-1"] } });
    }
  });

  it("lets only the runtimes with `invokes` call peers, and only those peers", () => {
    const peers = all(t, "AWS::IAM::RolePolicy");
    expect(peers).toHaveLength(1);
    expect(JSON.stringify(peers[0]?.Properties.PolicyDocument)).toContain("runtime-endpoint/*");
    expect(JSON.stringify(peers[0]?.Properties.PolicyDocument)).toContain("Runtimetriage");
    expect(JSON.stringify(peers[0]?.Properties.PolicyDocument)).not.toContain("Runtimesupervisor");
  });
});

describe("execution roles", () => {
  const t = runtime({ runtimes: { supervisor: { ...supervisor, invokes: [], bedrockModelArns: ["arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-pro-v1:0"], queryVectors: true } }, guardrailArn: "arn:aws:bedrock:us-east-1:111122223333:guardrail/abc", vectorIndexArn: "arn:aws:s3vectors:us-east-1:111122223333:bucket/v/index/i" });
  const statements = (all(t, "AWS::IAM::Role")[0]?.Properties.Policies[0].PolicyDocument.Statement ?? []) as Array<Record<string, any>>;

  it("denies user-id workload tokens and grants no Memory data-plane action", () => {
    expect(statements.find((s) => s["Sid"] === "NoUserIdTokens")).toMatchObject({ Effect: "Deny", Action: "bedrock-agentcore:GetWorkloadAccessTokenForUserId" });
    const actions = statements.flatMap((s) => [s["Action"]].flat() as string[]);
    expect(actions.filter((a) => /CreateEvent|ListEvents|RetrieveMemoryRecords|ListMemoryRecords/.test(a))).toEqual([]);
  });

  it("names models, the guardrail and the vector index exactly, and uses a wildcard resource only where the service has none", () => {
    expect(statements.find((s) => s["Sid"] === "InvokeModels")?.["Resource"]).toEqual(["arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-pro-v1:0"]);
    expect(statements.find((s) => s["Sid"] === "ApplyGuardrail")?.["Resource"]).toContain("guardrail/abc");
    expect(statements.find((s) => s["Sid"] === "QueryVectors")?.["Resource"]).toContain("index/i");
    const wild = statements.filter((s) => [s["Resource"]].flat().includes("*") && s["Effect"] === "Allow").map((s) => s["Sid"]).sort();
    expect(wild).toEqual(["EcrAuthorization", "Metrics", "XRay"]); // docs/adr/0001-wildcard-resources.md
    expect(statements.find((s) => s["Sid"] === "Metrics")?.["Condition"]).toEqual({ StringEquals: { "cloudwatch:namespace": "bedrock-agentcore" } });
  });

  it("trusts the AgentCore service for this account only", () => {
    expect(JSON.stringify(all(t, "AWS::IAM::Role")[0]?.Properties.AssumeRolePolicyDocument)).toContain('"aws:SourceAccount":"111122223333"');
  });

  it("gives OBO, secret and signing permissions only when asked", () => {
    const withObo = runtime({ runtimes: { supervisor: { ...supervisor, invokes: [], oauth2CredentialProviderArns: ["arn:aws:bedrock-agentcore:us-east-1:111122223333:token-vault/default/oauth2credentialprovider/shield-obo"], oauth2SecretArns: ["arn:aws:secretsmanager:us-east-1:111122223333:secret:s-AbCdEf"], kmsSignKeyArns: [KEY] } } });
    const sids = ((all(withObo, "AWS::IAM::Role")[0]?.Properties.Policies[0].PolicyDocument.Statement ?? []) as Array<{ Sid: string }>).map((s) => s.Sid);
    expect(sids).toEqual(expect.arrayContaining(["OboTokenExchange", "OboProviderSecret", "SignAgentCards"]));
    expect(statements.map((s) => s["Sid"])).not.toEqual(expect.arrayContaining(["OboTokenExchange"]));
  });
});

describe("vended logs", () => {
  const t = runtime();

  it("shares one CloudWatch Logs resource policy for every delivery", () => {
    t.resourceCountIs("AWS::Logs::ResourcePolicy", 1);
    runtime({ createSharedDeliveryPolicy: false }).resourceCountIs("AWS::Logs::ResourcePolicy", 0);
  });

  it("encrypts every log group with the data key and expires it", () => {
    const groups = all(t, "AWS::Logs::LogGroup");
    expect(groups).toHaveLength(3); // two runtimes and the extra source
    for (const g of groups) expect(g.Properties).toMatchObject({ RetentionInDays: 30, KmsKeyId: KEY });
  });

  it("delivers TRACES to X-Ray only for the source that asks, never for a runtime", () => {
    t.resourceCountIs("AWS::Logs::DeliveryDestination", 4); // three CWL and one X-Ray
    expect(all(t, "AWS::Logs::DeliverySource").filter((s) => s.Properties.LogType === "TRACES")).toHaveLength(1);
  });
});

describe("runtime input checks (the Terraform validations)", () => {
  const bad = (spec: Partial<RuntimeSpec>): Partial<RuntimeV2Props> => ({ runtimes: { supervisor: { ...supervisor, invokes: [], ...spec } } });
  it.each([
    [bad({ containerUri: "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/x:latest" }), /latest/],
    [bad({ containerUri: "111122223333.dkr.ecr.us-east-1.amazonaws.com/shield/x" }), /pinned/],
    [bad({ containerUri: "docker.io/x:1" }), /pinned/],
    [bad({ idleSessionTimeoutSeconds: 30 }), /idleSessionTimeoutSeconds/],
    [bad({ idleSessionTimeoutSeconds: 29000 }), /idleSessionTimeoutSeconds/],
    [bad({ environmentVariables: { BIG: "x".repeat(5000) } }), /4096/],
    [bad({ invokes: ["supervisor"] }), /invokes/],
    [bad({ invokes: ["ghost"] }), /invokes/],
    [bad({ bedrockModelArns: ["arn:aws:bedrock:*::foundation-model/*"] }), /wildcards/],
    [{ jwtAllowedClients: [] }, /allowed client/],
    [{ ssmParameterPrefix: "agentcore/" }, /ssmParameterPrefix/],
    [{ privateVpc: { subnetIds: [], securityGroupIds: ["sg-1"] } }, /subnet/],
  ] as Array<[Partial<RuntimeV2Props>, RegExp]>)("rejects %#", (extra, message) => {
    expect(() => runtime(extra)).toThrow(message);
  });
});

function identity(extra: Partial<IdentityOboProps> = {}): Template {
  const stack = new Stack(new App(), "i", { env });
  new IdentityObo(stack, "Identity", {
    namePrefix: "shield", clientCredentialsSecretArn: "arn:aws:secretsmanager:us-east-1:111122223333:secret:shield-obo-AbCdEf",
    downstreamDiscoveryUrl: "https://idp.example.com/.well-known/openid-configuration", ...extra,
  });
  return Template.fromStack(stack);
}

describe("identity OBO", () => {
  it("keeps the client secret out of the template: both values are Secrets Manager references", () => {
    const t = identity();
    const text = JSON.stringify(t.toJSON());
    expect(text).toContain("{{resolve:secretsmanager:arn:aws:secretsmanager:us-east-1:111122223333:secret:shield-obo-AbCdEf:SecretString:client_secret}}");
    expect(text).toContain(":SecretString:client_id}}");
    t.hasResourceProperties("AWS::BedrockAgentCore::OAuth2CredentialProvider", {
      Name: "shield-obo", CredentialProviderVendor: "CustomOauth2",
      Oauth2ProviderConfigInput: { CustomOauth2ProviderConfig: Match.objectLike({ ClientAuthenticationMethod: "CLIENT_SECRET_BASIC", OnBehalfOfTokenExchangeConfig: { GrantType: "TOKEN_EXCHANGE", TokenExchangeGrantTypeConfig: { ActorTokenContent: "NONE" } } }) },
    });
  });

  it("lets AgentCore read the secret itself in external mode", () => {
    const t = identity({ credentialsMode: "external", externalClientId: "downstream-client" });
    t.hasResourceProperties("AWS::BedrockAgentCore::OAuth2CredentialProvider", {
      Oauth2ProviderConfigInput: { CustomOauth2ProviderConfig: Match.objectLike({ ClientId: "downstream-client", ClientSecretSource: "EXTERNAL", ClientSecretConfig: Match.objectLike({ JsonKey: "client_secret" }) }) },
    });
    expect(JSON.stringify(t.toJSON())).not.toContain("{{resolve:");
  });

  it("sends actor scopes only for an M2M actor token and no actor settings for the JWT grant", () => {
    const m2m = identity({ actorTokenContent: "M2M", actorTokenScopes: ["a:b"] });
    m2m.hasResourceProperties("AWS::BedrockAgentCore::OAuth2CredentialProvider", { Oauth2ProviderConfigInput: { CustomOauth2ProviderConfig: Match.objectLike({ OnBehalfOfTokenExchangeConfig: { GrantType: "TOKEN_EXCHANGE", TokenExchangeGrantTypeConfig: { ActorTokenContent: "M2M", ActorTokenScopes: ["a:b"] } } }) } });
    const jwt = identity({ oboGrantType: "JWT_AUTHORIZATION_GRANT" });
    jwt.hasResourceProperties("AWS::BedrockAgentCore::OAuth2CredentialProvider", { Oauth2ProviderConfigInput: { CustomOauth2ProviderConfig: Match.objectLike({ OnBehalfOfTokenExchangeConfig: { GrantType: "JWT_AUTHORIZATION_GRANT" } }) } });
  });

  it("creates workload identities with https return URLs only", () => {
    identity({ workloadIdentities: { bff: { allowedReturnUrls: ["https://app.example.com/cb"] } } }).hasResourceProperties("AWS::BedrockAgentCore::WorkloadIdentity", { Name: "shield-bff" });
    expect(() => identity({ workloadIdentities: { bff: { allowedReturnUrls: ["http://app.example.com/cb"] } } })).toThrow(/https/);
  });

  it.each([
    [{ clientCredentialsSecretArn: "not-an-arn" }, /secret ARN/],
    [{ downstreamDiscoveryUrl: "http://idp/.well-known/openid-configuration" }, /https/],
    [{ credentialsMode: "external" }, /externalClientId/],
    [{ oboGrantType: "NOPE" }, /oboGrantType/],
    [{ actorTokenContent: "NOPE" }, /actorTokenContent/],
  ] as unknown as Array<[Partial<IdentityOboProps>, RegExp]>)("rejects %#", (extra, message) => {
    expect(() => identity(extra)).toThrow(message);
  });
});

function registry(extra: Partial<RegistryObsProps> = {}): Template {
  const stack = new Stack(new App(), "g", { env });
  new RegistryObs(stack, "Registry", { namePrefix: "shield", kmsKeyArn: KEY, ...extra });
  return Template.fromStack(stack);
}

describe("registry", () => {
  const principals = { Admin: ["arn:aws:iam::111122223333:role/admin"], Curator: ["arn:aws:iam::111122223333:role/curator"] };

  it("requires a Curator for every record and encrypts the registry", () => {
    registry().hasResourceProperties("AWS::AgentRegistry::Registry", { Name: "shield-registry", AuthorizerType: "AWS_IAM", ApprovalConfiguration: { AutoApprovalRules: [] }, EncryptionConfiguration: { KmsKeyArn: KEY } });
  });

  it("builds each persona role from personas.json, with the same allow and deny actions", () => {
    const t = registry({ personaPrincipals: principals });
    const personas = (JSON.parse(readFileSync(PERSONAS_FILE, "utf-8")) as { personas: Record<string, { allow: string[]; deny: string[] }> }).personas;
    for (const [name, who] of Object.entries(principals)) {
      const role = all(t, "AWS::IAM::Role").find((r) => r.Properties.RoleName === `shield-registry-${name.toLowerCase()}`);
      expect(role?.Properties.AssumeRolePolicyDocument.Statement[0].Principal.AWS).toEqual(who);
      const [allow, deny] = role?.Properties.Policies[0].PolicyDocument.Statement as Array<{ Action: string[]; Effect: string }>;
      expect(allow?.Action).toEqual(personas[name]?.allow);
      expect(deny).toMatchObject({ Effect: "Deny", Action: personas[name]?.deny });
    }
  });

  it("gives only the Admin the account scope", () => {
    const t = registry({ personaPrincipals: principals });
    const text = (name: string): string => JSON.stringify(all(t, "AWS::IAM::Role").find((r) => r.Properties.RoleName === `shield-registry-${name}`)?.Properties.Policies);
    expect(text("admin")).toContain("agent-registry:us-east-1:111122223333:*");
    expect(text("curator")).not.toContain("agent-registry:us-east-1:111122223333:*");
  });

  it("schedules the publisher with retries and lets EventBridge invoke it", () => {
    const t = registry({ publisherLambdaArn: "arn:aws:lambda:us-east-1:111122223333:function:shield-registry-publisher" });
    t.hasResourceProperties("AWS::Events::Rule", { ScheduleExpression: "rate(15 minutes)", State: "ENABLED", Targets: [Match.objectLike({ RetryPolicy: { MaximumRetryAttempts: 2, MaximumEventAgeInSeconds: 3600 } })] });
    t.hasResourceProperties("AWS::Lambda::Permission", { Principal: "events.amazonaws.com", Action: "lambda:InvokeFunction" });
    registry().resourceCountIs("AWS::Events::Rule", 0);
  });

  it.each([
    [{ personaPrincipals: { Owner: ["arn:aws:iam::111122223333:role/x"] } }, /Persona keys/],
    [{ personaPrincipals: { Admin: ["arn:aws:iam::111122223333:root"] } }, /IAM role or user/],
    [{ personaPrincipals: { Admin: ["*"] } }, /IAM role or user/],
    [{ personaPrincipals: { Admin: ["arn:aws:iam::111122223333:role/x"], Curator: ["arn:aws:iam::111122223333:role/x"] } }, /only one persona/],
    [{ publisherLambdaArn: "arn:aws:s3:::b" }, /Lambda function ARN/],
  ] as Array<[Partial<RegistryObsProps>, RegExp]>)("rejects %#", (extra, message) => {
    expect(() => registry(extra)).toThrow(message);
  });
});

describe("the whole stack with runtimes", () => {
  it("attaches the runtime targets to the HTTP Gateway and wires the OBO provider into the runtime that uses it", () => {
    const config = loadConfig({
      runtimes: { supervisor: { ...supervisor, useObo: true, signCards: true }, triage },
      httpGatewayRuntimeTargets: ["triage"],
      obo: { clientCredentialsSecretArn: "arn:aws:secretsmanager:us-east-1:111122223333:secret:shield-obo-AbCdEf", downstreamDiscoveryUrl: "https://idp.example.com/.well-known/openid-configuration" },
    });
    const t = Template.fromStack(new ShieldStack(new App(), "s", { config, env }));
    t.resourceCountIs("AWS::BedrockAgentCore::Runtime", 2);
    t.hasResourceProperties("AWS::BedrockAgentCore::GatewayTarget", { Name: "triage", TargetConfiguration: { Http: { AgentcoreRuntime: Match.objectLike({ Qualifier: "DEFAULT" }) } } });
    const json = JSON.stringify(t.toJSON());
    expect(json).toContain("OboTokenExchange");
    expect(json).toContain("SignAgentCards");
    expect(json).toContain("gateway-http");
  });

  it("refuses useObo without obo settings, and a target that is not a runtime", () => {
    expect(() => new ShieldStack(new App(), "s", { config: loadConfig({ runtimes: { supervisor: { ...supervisor, useObo: true } } }), env })).toThrow(/useObo/);
    expect(() => new ShieldStack(new App(), "s", { config: loadConfig({ httpGatewayRuntimeTargets: ["ghost"] }), env })).toThrow(/not a runtime/);
  });
});
