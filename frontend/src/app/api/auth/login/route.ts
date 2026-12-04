import { NextResponse } from "next/server";

import { COOKIE, COOKIE_OPTIONS, authorizeUrl, cognitoConfig, pkceChallenge, randomToken } from "@/lib/auth/cognito";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Start Cognito sign-in with PKCE. The verifier, state, and nonce stay in a 10-minute httpOnly cookie. */
export async function GET(): Promise<Response> {
  const cfg = cognitoConfig();
  const verifier = randomToken(48);
  const state = randomToken(24);
  const nonce = randomToken(24);
  const response = NextResponse.redirect(authorizeUrl(cfg, state, await pkceChallenge(verifier), nonce));
  response.cookies.set(COOKIE.pkce, Buffer.from(JSON.stringify({ verifier, state, nonce })).toString("base64url"), {
    ...COOKIE_OPTIONS,
    maxAge: 600,
  });
  response.headers.set("Cache-Control", "no-store");
  return response;
}
