/**
 * Cognito Hosted UI sign-in with Authorization Code + PKCE (S256), handled by the server.
 *
 * - `/api/auth/login` creates the verifier, state, and nonce, keeps them in short-lived
 *   httpOnly cookies, and redirects to `/oauth2/authorize`.
 * - `/api/auth/callback` checks the state, exchanges the code at `/oauth2/token` with the
 *   verifier, and stores the tokens in httpOnly, Secure, SameSite=Lax cookies.
 * - The browser never reads a token. The BFF reads them from cookies and forwards the bearer
 *   token to AgentCore, whose JWT authorizer verifies the signature. The BFF itself checks
 *   expiry, issuer, and audience so it never forwards an obviously wrong token.
 *
 * The app client is a public client (no secret), as PKCE intends.
 */

import "server-only";

export const COOKIE = {
  tokens: "shield_tokens",
  pkce: "shield_pkce",
} as const;

export interface CognitoConfig {
  domain: string;
  clientId: string;
  redirectUri: string;
  issuer: string;
  scopes: string;
  forwardToken: "access" | "id";
}

export function cognitoConfig(env: Record<string, string | undefined> = process.env): CognitoConfig {
  const domain = env.COGNITO_DOMAIN ?? "";
  const clientId = env.COGNITO_CLIENT_ID ?? "";
  const redirectUri = env.COGNITO_REDIRECT_URI ?? "";
  const issuer = env.COGNITO_ISSUER ?? "";
  if (![domain, redirectUri, issuer].every((u) => u.startsWith("https://")) || !/^[a-z0-9]{1,128}$/i.test(clientId)) {
    throw new Error("Cognito is not configured (COGNITO_DOMAIN, COGNITO_CLIENT_ID, COGNITO_REDIRECT_URI, COGNITO_ISSUER)");
  }
  return {
    domain: domain.replace(/\/+$/, ""),
    clientId,
    redirectUri,
    issuer: issuer.replace(/\/+$/, ""),
    scopes: env.COGNITO_SCOPES ?? "openid email",
    forwardToken: env.SHIELD_FORWARD_TOKEN === "id" ? "id" : "access",
  };
}

const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

export function randomToken(bytes = 32): string {
  return b64url(globalThis.crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function pkceChallenge(verifier: string): Promise<string> {
  return b64url(new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}

export function authorizeUrl(cfg: CognitoConfig, state: string, challenge: string, nonce: string): string {
  const q = new URLSearchParams({
    response_type: "code",
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    scope: cfg.scopes,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  return `${cfg.domain}/oauth2/authorize?${q.toString()}`;
}

export interface TokenSet {
  access_token: string;
  id_token: string;
  expires_at: number;
}

export async function exchangeCode(cfg: CognitoConfig, code: string, verifier: string, fetchImpl: typeof fetch = fetch): Promise<TokenSet> {
  const response = await fetchImpl(`${cfg.domain}/oauth2/token`, {
    method: "POST",
    redirect: "error",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", client_id: cfg.clientId, code, redirect_uri: cfg.redirectUri, code_verifier: verifier }).toString(),
  });
  if (!response.ok) throw new Error(`token exchange failed with status ${response.status}`);
  const body = (await response.json()) as Record<string, unknown>;
  if (typeof body.access_token !== "string" || typeof body.id_token !== "string" || typeof body.expires_in !== "number") {
    throw new Error("token response is incomplete");
  }
  return { access_token: body.access_token, id_token: body.id_token, expires_at: Math.floor(Date.now() / 1000) + body.expires_in };
}

export interface Claims {
  sub: string;
  iss: string;
  exp: number;
  [key: string]: unknown;
}

/** Read JWT claims without verifying the signature (AgentCore verifies it). Returns null if malformed. */
export function readClaims(token: string): Claims | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as Record<string, unknown>;
    if (typeof claims.sub !== "string" || typeof claims.iss !== "string" || typeof claims.exp !== "number") return null;
    return claims as Claims;
  } catch {
    return null;
  }
}

/** Pick the token to forward and check it is unexpired, from this issuer, and for this client. */
export function usableToken(cfg: CognitoConfig, tokens: TokenSet | null, nowSeconds = Math.floor(Date.now() / 1000)): { token: string; claims: Claims } | null {
  if (!tokens) return null;
  const token = cfg.forwardToken === "id" ? tokens.id_token : tokens.access_token;
  const claims = readClaims(token);
  if (!claims || claims.exp <= nowSeconds + 30 || claims.iss !== cfg.issuer) return null;
  const client = cfg.forwardToken === "id" ? claims.aud : claims.client_id;
  if (client !== cfg.clientId) return null;
  return { token, claims };
}

export function parseTokenCookie(value: string | undefined): TokenSet | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(Buffer.from(value, "base64url").toString("utf8")) as TokenSet;
    return typeof parsed.access_token === "string" && typeof parsed.id_token === "string" ? parsed : null;
  } catch {
    return null;
  }
}

export function serializeTokenCookie(tokens: TokenSet): string {
  return Buffer.from(JSON.stringify(tokens), "utf8").toString("base64url");
}

export const COOKIE_OPTIONS = { httpOnly: true, secure: true, sameSite: "lax" as const, path: "/" };
