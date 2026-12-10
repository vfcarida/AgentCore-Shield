// AgentCore Identity for on-behalf-of token exchange (RFC 8693 TOKEN_EXCHANGE, or RFC 7523
// JWT_AUTHORIZATION_GRANT) to downstream OAuth resources, plus workload identities. Mirrors
// infra/terraform/modules/identity-obo.
//
// The OAuth client secret never appears in the template:
// - credentialsMode "write_only" (default): the client ID and secret are CloudFormation dynamic references to
//   Secrets Manager, resolved at deploy time. Bump credentialsVersion by rotating the secret and redeploying.
// - credentialsMode "external": clientSecretSource EXTERNAL; AgentCore reads the secret from Secrets Manager
//   itself, so only the client ID (not a secret) is in the template.
//
// Not ported: Terraform also sets the default token vault to the customer managed key (manage_token_vault_cmk).
// CloudFormation has no resource for the token vault key, so set it once with the SetTokenVaultCMK API
// (aws bedrock-agentcore-control set-token-vault-cmk) before you rely on the vault.
import { aws_bedrockagentcore as agentcore } from "aws-cdk-lib";
import { Construct } from "constructs";

const SECRET_ARN = /^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:.+$/;
const JSON_KEY = /^[A-Za-z0-9_.-]{1,64}$/;

export interface IdentityOboProps {
  readonly namePrefix: string;
  /** Secrets Manager secret (JSON) with the downstream OAuth client credentials. Required in both modes. */
  readonly clientCredentialsSecretArn: string;
  readonly downstreamDiscoveryUrl: string;
  readonly credentialsMode?: "write_only" | "external";
  readonly clientIdJsonKey?: string;
  readonly clientSecretJsonKey?: string;
  /** Client ID for external mode. A client ID is not a secret. */
  readonly externalClientId?: string;
  readonly clientAuthenticationMethod?: "CLIENT_SECRET_BASIC" | "CLIENT_SECRET_POST" | "AWS_IAM_ID_TOKEN_JWT" | "PRIVATE_KEY_JWT";
  readonly oboGrantType?: "TOKEN_EXCHANGE" | "JWT_AUTHORIZATION_GRANT";
  readonly actorTokenContent?: "NONE" | "M2M" | "AWS_IAM_ID_TOKEN_JWT";
  readonly actorTokenScopes?: readonly string[];
  /** Workload identities for callers that are not AgentCore Runtimes (Runtimes get one automatically). */
  readonly workloadIdentities?: Readonly<Record<string, { readonly allowedReturnUrls: readonly string[] }>>;
}

export class IdentityObo extends Construct {
  readonly provider: agentcore.CfnOAuth2CredentialProvider;
  readonly workloadIdentities: ReadonlyMap<string, agentcore.CfnWorkloadIdentity>;
  /** Secrets the runtimes must read for the OBO flow (the external secret in external mode). */
  readonly secretArns: readonly string[];

  constructor(scope: Construct, id: string, props: IdentityOboProps) {
    super(scope, id);
    const mode = props.credentialsMode ?? "write_only";
    const grant = props.oboGrantType ?? "TOKEN_EXCHANGE";
    const actor = props.actorTokenContent ?? "NONE";
    const idKey = props.clientIdJsonKey ?? "client_id";
    const secretKey = props.clientSecretJsonKey ?? "client_secret";

    if (!["write_only", "external"].includes(mode)) throw new Error("credentialsMode must be write_only or external.");
    if (!SECRET_ARN.test(props.clientCredentialsSecretArn)) throw new Error("clientCredentialsSecretArn must be a Secrets Manager secret ARN.");
    if (!props.downstreamDiscoveryUrl.startsWith("https://") || !props.downstreamDiscoveryUrl.endsWith("/.well-known/openid-configuration")) {
      throw new Error("downstreamDiscoveryUrl must be an https URL ending in /.well-known/openid-configuration.");
    }
    if (!["TOKEN_EXCHANGE", "JWT_AUTHORIZATION_GRANT"].includes(grant)) throw new Error("oboGrantType must be TOKEN_EXCHANGE or JWT_AUTHORIZATION_GRANT.");
    if (!["NONE", "M2M", "AWS_IAM_ID_TOKEN_JWT"].includes(actor)) throw new Error("actorTokenContent must be NONE, M2M, or AWS_IAM_ID_TOKEN_JWT.");
    if (![idKey, secretKey].every((k) => JSON_KEY.test(k))) throw new Error("JSON keys must be 1 to 64 characters of letters, digits, underscore, dot or hyphen.");
    if (mode === "external" && !props.externalClientId) throw new Error("externalClientId is required when credentialsMode is external.");
    for (const w of Object.values(props.workloadIdentities ?? {})) {
      if (w.allowedReturnUrls.some((u) => !u.startsWith("https://"))) throw new Error("OAuth2 return URLs must be https.");
    }

    // A dynamic reference keeps the secret value out of the template, the stack outputs and the CDK context.
    const reference = (key: string): string => `{{resolve:secretsmanager:${props.clientCredentialsSecretArn}:SecretString:${key}}}`;

    this.provider = new agentcore.CfnOAuth2CredentialProvider(this, "Obo", {
      name: `${props.namePrefix}-obo`,
      credentialProviderVendor: "CustomOauth2",
      oauth2ProviderConfigInput: {
        customOauth2ProviderConfig: {
          ...(mode === "write_only"
            ? { clientId: reference(idKey), clientSecret: reference(secretKey) }
            : {
                clientId: props.externalClientId,
                clientSecretSource: "EXTERNAL",
                clientSecretConfig: { secretId: props.clientCredentialsSecretArn, jsonKey: secretKey },
              }),
          clientAuthenticationMethod: props.clientAuthenticationMethod ?? "CLIENT_SECRET_BASIC",
          oauthDiscovery: { discoveryUrl: props.downstreamDiscoveryUrl },
          onBehalfOfTokenExchangeConfig: {
            grantType: grant,
            ...(grant === "TOKEN_EXCHANGE"
              ? { tokenExchangeGrantTypeConfig: { actorTokenContent: actor, ...(actor === "M2M" ? { actorTokenScopes: [...(props.actorTokenScopes ?? [])] } : {}) } }
              : {}),
          },
        },
      },
    });
    this.secretArns = mode === "external" ? [props.clientCredentialsSecretArn] : [];

    const identities = new Map<string, agentcore.CfnWorkloadIdentity>();
    for (const [key, w] of Object.entries(props.workloadIdentities ?? {})) {
      identities.set(key, new agentcore.CfnWorkloadIdentity(this, `WorkloadIdentity-${key}`, {
        name: `${props.namePrefix}-${key}`,
        allowedResourceOauth2ReturnUrls: [...w.allowedReturnUrls],
      }));
    }
    this.workloadIdentities = identities;
  }
}
