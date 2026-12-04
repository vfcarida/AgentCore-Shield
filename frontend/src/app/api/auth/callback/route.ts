import { cookies } from "next/headers";
import { NextResponse } from "next/server";

import { COOKIE, COOKIE_OPTIONS, cognitoConfig, exchangeCode, readClaims, serializeTokenCookie } from "@/lib/auth/cognito";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Finish sign-in: check state and nonce, exchange the code with the PKCE verifier, set the token cookie. */
export async function GET(request: Request): Promise<Response> {
  const cfg = cognitoConfig();
  const url = new URL(request.url);
  const jar = await cookies();
  const raw = jar.get(COOKIE.pkce)?.value;
  const home = new URL(process.env.NEXT_PUBLIC_BASE_PATH || "/", url.origin);
  const fail = (reason: string) => {
    const res = NextResponse.redirect(new URL(`?auth=${reason}`, home));
    res.cookies.delete(COOKIE.pkce);
    return res;
  };
  if (!raw) return fail("expired");
  let saved: { verifier: string; state: string; nonce: string };
  try {
    saved = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
  } catch {
    return fail("invalid");
  }
  const code = url.searchParams.get("code");
  if (!code || url.searchParams.get("state") !== saved.state) return fail("state");
  try {
    const tokens = await exchangeCode(cfg, code, saved.verifier);
    if (readClaims(tokens.id_token)?.nonce !== saved.nonce) return fail("nonce");
    const res = NextResponse.redirect(home);
    res.cookies.delete(COOKIE.pkce);
    res.cookies.set(COOKIE.tokens, serializeTokenCookie(tokens), { ...COOKIE_OPTIONS, maxAge: Math.max(0, tokens.expires_at - Math.floor(Date.now() / 1000)) });
    res.headers.set("Cache-Control", "no-store");
    return res;
  } catch {
    return fail("exchange");
  }
}
