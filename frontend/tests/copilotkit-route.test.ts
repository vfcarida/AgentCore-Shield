/**
 * The BFF route end to end with CopilotKit's real runtime: cookies are mocked, AgentCore is a
 * stubbed `fetch`. Checks that unauthenticated calls never reach AgentCore and that the bearer
 * token and session header are added on the server.
 */

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

const jar = new Map<string, string>();
vi.mock("next/headers", () => ({
  cookies: async () => ({ get: (name: string) => (jar.has(name) ? { name, value: jar.get(name)! } : undefined) }),
}));

const ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_Example";
const CLIENT = "abc123client";
const BLUE_ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/shield_blue-AbC123";
const RED_ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/shield_red-AbC123";

const jwt = (claims: Record<string, unknown>) => ["e30", Buffer.from(JSON.stringify(claims)).toString("base64url"), "sig"].join(".");

const runRequest = (agentId = "blue") =>
  new Request("https://playground.example.com/api/copilotkit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      method: "agent/run",
      params: { agentId },
      body: { threadId: "thread-1", runId: "run-1", messages: [], tools: [], context: [], state: {}, forwardedProps: {} },
    }),
  });

let upstream: { url: string; headers: Headers }[] = [];

beforeEach(() => {
  jar.clear();
  upstream = [];
  vi.stubEnv("COGNITO_DOMAIN", "https://shield-demo.auth.us-east-1.amazoncognito.com");
  vi.stubEnv("COGNITO_CLIENT_ID", CLIENT);
  vi.stubEnv("COGNITO_REDIRECT_URI", "https://playground.example.com/api/auth/callback");
  vi.stubEnv("COGNITO_ISSUER", ISSUER);
  vi.stubEnv("AGENTCORE_REGION", "us-east-1");
  vi.stubEnv("SHIELD_BLUE_RUNTIME_ARN", BLUE_ARN);
  vi.stubEnv("SHIELD_RED_RUNTIME_ARN", RED_ARN);
  vi.stubGlobal("fetch", async (url: RequestInfo | URL, init?: RequestInit) => {
    upstream.push({ url: String(url), headers: new Headers(init?.headers) });
    const events = [
      { type: "RUN_STARTED", threadId: "thread-1", runId: "run-1" },
      { type: "RUN_FINISHED", threadId: "thread-1", runId: "run-1" },
    ];
    return new Response(events.map((e) => `data: ${JSON.stringify(e)}\n\n`).join(""), { status: 200, headers: { "Content-Type": "text/event-stream" } });
  });
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

// The CopilotKit runtime takes several seconds to import cold; load it once, outside any test timeout.
let POST: (request: Request) => Promise<Response>;
beforeAll(async () => {
  ({ POST } = await import("@/app/api/copilotkit/route"));
}, 60_000);

const post = (request: Request) => POST(request);

const signIn = async (sub = "user-1") => {
  const { serializeTokenCookie } = await import("@/lib/auth/cognito");
  const token = jwt({ sub, iss: ISSUER, exp: Math.floor(Date.now() / 1000) + 3600, client_id: CLIENT });
  jar.set("shield_tokens", serializeTokenCookie({ access_token: token, id_token: token, expires_at: Math.floor(Date.now() / 1000) + 3600 }));
  return token;
};

describe("POST /api/copilotkit", () => {
  it("refuses a caller without a session cookie and never calls AgentCore", async () => {
    const response = await post(runRequest());
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "unauthorized" });
    expect(upstream).toEqual([]);
  });

  it("refuses an expired token", async () => {
    const { serializeTokenCookie } = await import("@/lib/auth/cognito");
    const expired = jwt({ sub: "user-1", iss: ISSUER, exp: 1, client_id: CLIENT });
    jar.set("shield_tokens", serializeTokenCookie({ access_token: expired, id_token: expired, expires_at: 1 }));
    const response = await post(runRequest());
    expect(response.status).toBe(401);
    await response.text();
    expect(upstream).toEqual([]);
  });

  it("fails closed when Cognito is not configured", async () => {
    vi.stubEnv("COGNITO_ISSUER", "");
    const response = await post(runRequest());
    expect(response.status).toBe(500);
    expect(await response.clone().json()).toEqual({ error: "unavailable" });
    await response.text();
    expect(upstream).toEqual([]);
  });

  it("calls the Blue runtime with the bearer token and a derived session header", async () => {
    const { deriveSessionId } = await import("@/lib/agentcore/session");
    const token = await signIn();
    const response = await post(runRequest("blue"));
    expect(response.status).toBe(200);
    const body = await response.text();
    expect(body).toContain("RUN_FINISHED");
    expect(body).not.toContain(token);
    expect(upstream).toHaveLength(1);
    expect(upstream[0].url).toBe(`https://bedrock-agentcore.us-east-1.amazonaws.com/runtimes/${encodeURIComponent(BLUE_ARN)}/invocations/`);
    expect(upstream[0].headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(upstream[0].headers.get("x-amzn-bedrock-agentcore-runtime-session-id")).toBe(deriveSessionId("user-1", "thread-1", "blue"));
  });

  it("routes the red pane to the Red runtime with its own session", async () => {
    const { deriveSessionId } = await import("@/lib/agentcore/session");
    await signIn();
    const response = await post(runRequest("red"));
    await response.text();
    expect(upstream).toHaveLength(1);
    expect(upstream[0].url).toContain(encodeURIComponent(RED_ARN));
    expect(upstream[0].headers.get("x-amzn-bedrock-agentcore-runtime-session-id")).toBe(deriveSessionId("user-1", "thread-1", "red"));
  });

  it("fails closed when a runtime ARN is missing", async () => {
    vi.stubEnv("SHIELD_BLUE_RUNTIME_ARN", "");
    await signIn();
    const response = await post(runRequest("blue"));
    expect(response.status).toBe(500);
    await response.text();
    expect(upstream).toEqual([]);
  });
});
