import { cookies } from "next/headers";

import { COOKIE, cognitoConfig, parseTokenCookie, usableToken } from "@/lib/auth/cognito";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Tell the UI whether the user is signed in. Never returns a token. */
export async function GET(): Promise<Response> {
  let authenticated = false;
  try {
    const jar = await cookies();
    authenticated = usableToken(cognitoConfig(), parseTokenCookie(jar.get(COOKIE.tokens)?.value)) !== null;
  } catch {
    authenticated = false;
  }
  return Response.json({ authenticated, liveConfigured: Boolean(process.env.SHIELD_BLUE_RUNTIME_ARN) }, { headers: { "Cache-Control": "no-store" } });
}

/** Sign out locally by deleting the token cookie. */
export async function DELETE(): Promise<Response> {
  const jar = await cookies();
  jar.delete(COOKIE.tokens);
  return new Response(null, { status: 204 });
}
