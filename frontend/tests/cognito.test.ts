import { createHash } from "node:crypto";

import { describe, expect, it } from "vitest";

import {
  authorizeUrl,
  cognitoConfig,
  exchangeCode,
  parseTokenCookie,
  pkceChallenge,
  randomToken,
  readClaims,
  serializeTokenCookie,
  usableToken,
  type TokenSet,
} from "@/lib/auth/cognito";

const ENV = {
  COGNITO_DOMAIN: "https://shield-demo.auth.us-east-1.amazoncognito.com/",
  COGNITO_CLIENT_ID: "abc123client",
  COGNITO_REDIRECT_URI: "https://playground.example.com/api/auth/callback",
  COGNITO_ISSUER: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example",
};
const cfg = cognitoConfig(ENV);
const NOW = 1_800_000_000;

const jwt = (claims: Record<string, unknown>) =>
  ["e30", Buffer.from(JSON.stringify(claims)).toString("base64url"), "sig"].join(".");

const access = (over: Record<string, unknown> = {}) => jwt({ sub: "u1", iss: cfg.issuer, exp: NOW + 3600, client_id: cfg.clientId, token_use: "access", ...over });
const idToken = (over: Record<string, unknown> = {}) => jwt({ sub: "u1", iss: cfg.issuer, exp: NOW + 3600, aud: cfg.clientId, token_use: "id", ...over });
const tokens = (a = access(), i = idToken()): TokenSet => ({ access_token: a, id_token: i, expires_at: NOW + 3600 });

describe("cognitoConfig", () => {
  it("normalizes trailing slashes and defaults to the access token", () => {
    expect(cfg.domain).toBe("https://shield-demo.auth.us-east-1.amazoncognito.com");
    expect(cfg.forwardToken).toBe("access");
    expect(cfg.scopes).toBe("openid email");
  });

  it("fails closed when anything is missing or not https", () => {
    expect(() => cognitoConfig({})).toThrow();
    expect(() => cognitoConfig({ ...ENV, COGNITO_DOMAIN: "http://insecure.example.com" })).toThrow();
    expect(() => cognitoConfig({ ...ENV, COGNITO_CLIENT_ID: "bad id!" })).toThrow();
  });
});

describe("PKCE", () => {
  it("computes the RFC 7636 S256 challenge (appendix B vector)", async () => {
    expect(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("creates high-entropy url-safe tokens", () => {
    const a = randomToken();
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(randomToken()).not.toBe(a);
  });

  it("builds the authorize URL with S256, state, and nonce", async () => {
    const verifier = randomToken();
    const challenge = await pkceChallenge(verifier);
    const url = new URL(authorizeUrl(cfg, "state-1", challenge, "nonce-1"));
    expect(url.origin + url.pathname).toBe(`${cfg.domain}/oauth2/authorize`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      response_type: "code",
      client_id: cfg.clientId,
      redirect_uri: cfg.redirectUri,
      scope: "openid email",
      state: "state-1",
      nonce: "nonce-1",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    });
  });
});

describe("exchangeCode", () => {
  it("posts the verifier as a public client (no secret) and refuses redirects", async () => {
    let seen: { url: string; init: RequestInit } | null = null;
    const fetchImpl = (async (url: RequestInfo | URL, init?: RequestInit) => {
      seen = { url: String(url), init: init ?? {} };
      return new Response(JSON.stringify({ access_token: "a", id_token: "i", expires_in: 3600, token_type: "Bearer" }), { status: 200 });
    }) as typeof fetch;
    const result = await exchangeCode(cfg, "code-1", "verifier-1", fetchImpl);
    expect(result.access_token).toBe("a");
    expect(seen!.url).toBe(`${cfg.domain}/oauth2/token`);
    expect(seen!.init.redirect).toBe("error");
    const form = new URLSearchParams(String(seen!.init.body));
    expect(Object.fromEntries(form)).toEqual({ grant_type: "authorization_code", client_id: cfg.clientId, code: "code-1", redirect_uri: cfg.redirectUri, code_verifier: "verifier-1" });
    expect(new Headers(seen!.init.headers).get("authorization")).toBeNull();
  });

  it("throws on an error status or an incomplete response", async () => {
    const fail = (async () => new Response("{}", { status: 400 })) as typeof fetch;
    await expect(exchangeCode(cfg, "c", "v", fail)).rejects.toThrow(/400/);
    const partial = (async () => new Response(JSON.stringify({ access_token: "a" }), { status: 200 })) as typeof fetch;
    await expect(exchangeCode(cfg, "c", "v", partial)).rejects.toThrow();
  });
});

describe("usableToken", () => {
  it("accepts an unexpired access token from this issuer for this client", () => {
    expect(usableToken(cfg, tokens(), NOW)?.claims.sub).toBe("u1");
  });

  it.each([
    ["expired", { exp: NOW - 1 }],
    ["expiring within 30 s", { exp: NOW + 30 }],
    ["another issuer", { iss: "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Other" }],
    ["another client", { client_id: "otherclient" }],
    ["no sub", { sub: 7 }],
  ])("rejects an access token that is %s", (_name, over) => {
    expect(usableToken(cfg, tokens(access(over)), NOW)).toBeNull();
  });

  it("checks aud when forwarding the id token", () => {
    const idCfg = cognitoConfig({ ...ENV, SHIELD_FORWARD_TOKEN: "id" });
    expect(usableToken(idCfg, tokens(), NOW)?.token).toBe(idToken());
    expect(usableToken(idCfg, tokens(access(), idToken({ aud: "otherclient" })), NOW)).toBeNull();
  });

  it("rejects missing or malformed tokens", () => {
    expect(usableToken(cfg, null, NOW)).toBeNull();
    expect(usableToken(cfg, tokens("not-a-jwt"), NOW)).toBeNull();
    expect(readClaims("a.!!!.c")).toBeNull();
  });
});

describe("token cookie", () => {
  it("round-trips and rejects garbage", () => {
    const t = tokens();
    expect(parseTokenCookie(serializeTokenCookie(t))).toEqual(t);
    expect(parseTokenCookie(undefined)).toBeNull();
    expect(parseTokenCookie("%%%")).toBeNull();
    expect(parseTokenCookie(Buffer.from(JSON.stringify({ access_token: 1 })).toString("base64url"))).toBeNull();
  });
});
