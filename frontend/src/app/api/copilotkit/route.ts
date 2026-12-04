/**
 * BFF for Live AWS AgentCore mode (CopilotKit v2 runtime, single-route endpoint).
 *
 * Per request: read the Cognito tokens from the httpOnly cookie, reject the request if the
 * token is missing, expired, or not ours (401), and create one `BedrockAgentCoreRuntimeHttpAgent` per Playground pane:
 * `blue` (Shield enforced) and `red` (unprotected baseline). Red and Blue are separate
 * Supervisor deployments; the mode is fixed server-side by each deployment's SSM flag, never
 * by the browser.
 *
 * This file is excluded from the static (GitHub Pages) build; see next.config.ts.
 */

import { CopilotRuntime, createCopilotRuntimeHandler } from "@copilotkit/runtime/v2";
import { cookies } from "next/headers";

import { BedrockAgentCoreRuntimeHttpAgent } from "@/lib/agentcore/runtime-http-agent";
import { COOKIE, cognitoConfig, parseTokenCookie, usableToken } from "@/lib/auth/cognito";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

process.env.COPILOTKIT_TELEMETRY_DISABLED = "true";

class Unauthorized extends Error {}

/** The caller's forwardable token and claims, or `Unauthorized`. Fails closed on any config or cookie problem. */
async function authenticate() {
  const cfg = cognitoConfig();
  const jar = await cookies();
  const usable = usableToken(cfg, parseTokenCookie(jar.get(COOKIE.tokens)?.value));
  if (!usable) throw new Unauthorized("sign in again");
  return usable;
}

/**
 * One agent per pane. The Runtime session header is derived per run from the verified `sub`
 * and the run's AG-UI threadId (see `BedrockAgentCoreRuntimeHttpAgent.requestInit`). The
 * factory cannot read the thread: CopilotKit has consumed the request body by then.
 */
async function agentsFor(): Promise<Record<string, BedrockAgentCoreRuntimeHttpAgent>> {
  const usable = await authenticate();
  const region = process.env.AGENTCORE_REGION ?? "";
  const make = (mode: "red" | "blue", arn: string | undefined) => {
    if (!arn) throw new Error(`runtime ARN for ${mode} is not configured`);
    return new BedrockAgentCoreRuntimeHttpAgent({
      runtimeArn: arn,
      region,
      bearerToken: usable.token,
      subject: usable.claims.sub,
      mode,
      hitlApiUrl: mode === "blue" ? process.env.HITL_API_URL : undefined,
    });
  };
  return { blue: make("blue", process.env.SHIELD_BLUE_RUNTIME_ARN), red: make("red", process.env.SHIELD_RED_RUNTIME_ARN) };
}

// identifyUser scopes every CopilotKit thread to the Cognito subject that created it, so a
// thread id alone never grants access. The name is a fixed label to keep PII out of the runtime.
const runtimeInstance = new CopilotRuntime({
  agents: () => agentsFor(),
  identifyUser: async () => ({ id: (await authenticate()).claims.sub, name: "playground-user" }),
});
const handler = createCopilotRuntimeHandler({ runtime: runtimeInstance, basePath: "/api/copilotkit", mode: "single-route" });

export async function POST(request: Request): Promise<Response> {
  try {
    // Checked here, not only in the factory: CopilotKit turns factory errors into HTTP 500.
    await authenticate();
    return await handler(request);
  } catch (err) {
    const status = err instanceof Unauthorized ? 401 : 500;
    return Response.json({ error: status === 401 ? "unauthorized" : "unavailable" }, { status, headers: { "Cache-Control": "no-store" } });
  }
}
