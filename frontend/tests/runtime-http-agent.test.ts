import type { RunAgentInput } from "@ag-ui/core";
import { lastValueFrom, toArray } from "rxjs";
import { describe, expect, it } from "vitest";

import { BedrockAgentCoreRuntimeHttpAgent, buildRuntimeUrl, SESSION_HEADER } from "@/lib/agentcore/runtime-http-agent";
import { deriveSessionId } from "@/lib/agentcore/session";

const SESSION = deriveSessionId("cognito-sub-1", "t1", "blue");

const ARN = "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/shield_supervisor-AbC123";
const SUBJECT = "cognito-sub-1";
const APPROVAL = "0f9c3a1e-1b2d-4c3e-8f4a-5b6c7d8e9f01";
const TOKEN = "header.payload.signature";

interface Call {
  url: string;
  init: RequestInit;
}

function sse(events: object[]): Response {
  const body = events.map((e) => `data: ${JSON.stringify(e)}\n\n`).join("");
  return new Response(body, { status: 200, headers: { "Content-Type": "text/event-stream" } });
}

function mockFetch(hitlStatus = 200) {
  const calls: Call[] = [];
  const fn = (async (url: RequestInfo | URL, init?: RequestInit) => {
    const u = String(url);
    calls.push({ url: u, init: init ?? {} });
    if (u.includes("/approvals/")) return new Response(JSON.stringify({ status: "APPROVED" }), { status: hitlStatus, headers: { "Content-Type": "application/json" } });
    return sse([
      { type: "RUN_STARTED", threadId: "t1", runId: "r1" },
      { type: "RUN_FINISHED", threadId: "t1", runId: "r1" },
    ]);
  }) as typeof fetch;
  return { fn, calls };
}

const input = (forwardedProps: Record<string, unknown> = {}): RunAgentInput => ({
  threadId: "t1",
  runId: "r1",
  state: {},
  messages: [],
  tools: [],
  context: [],
  forwardedProps,
});

const agent = (fetchImpl: typeof fetch, hitlApiUrl: string | undefined = "https://hitl.example.com/prod/") =>
  new BedrockAgentCoreRuntimeHttpAgent({ runtimeArn: ARN, region: "us-east-1", bearerToken: TOKEN, subject: SUBJECT, mode: "blue", hitlApiUrl, fetch: fetchImpl });

const headersOf = (init: RequestInit): Record<string, string> => Object.fromEntries(new Headers(init.headers).entries());

describe("buildRuntimeUrl", () => {
  it("URL-encodes the whole ARN into the invocations path", () => {
    expect(buildRuntimeUrl(ARN, "us-east-1")).toBe(
      "https://bedrock-agentcore.us-east-1.amazonaws.com/runtimes/arn%3Aaws%3Abedrock-agentcore%3Aus-east-1%3A123456789012%3Aruntime%2Fshield_supervisor-AbC123/invocations/",
    );
  });

  it.each([
    ["arn:aws:lambda:us-east-1:123456789012:function/x", "us-east-1"],
    [`${ARN}/../x`, "us-east-1"],
    [ARN, "evil.com/"],
    [ARN, "us-east-1.attacker"],
  ])("rejects %s in %s", (arn, region) => {
    expect(() => buildRuntimeUrl(arn, region)).toThrow();
  });
});

describe("BedrockAgentCoreRuntimeHttpAgent", () => {
  it("refuses to start without a token, a subject, or a valid mode", () => {
    const { fn } = mockFetch();
    expect(() => new BedrockAgentCoreRuntimeHttpAgent({ runtimeArn: ARN, region: "us-east-1", bearerToken: "", subject: SUBJECT, mode: "blue", fetch: fn })).toThrow();
    expect(() => new BedrockAgentCoreRuntimeHttpAgent({ runtimeArn: ARN, region: "us-east-1", bearerToken: TOKEN, subject: "", mode: "blue", fetch: fn })).toThrow();
    expect(() => new BedrockAgentCoreRuntimeHttpAgent({ runtimeArn: ARN, region: "us-east-1", bearerToken: TOKEN, subject: SUBJECT, mode: "green" as never, fetch: fn })).toThrow();
    expect(() => agent(fn, "http://hitl.example.com")).toThrow();
  });

  it("sends the bearer token and the session header from the server, without following redirects", async () => {
    const { fn, calls } = mockFetch();
    const events = await lastValueFrom(agent(fn).run(input()).pipe(toArray()));
    expect(events.map((e) => e.type)).toEqual(["RUN_STARTED", "RUN_FINISHED"]);
    expect(calls).toHaveLength(1);
    expect(calls[0].url).toBe(buildRuntimeUrl(ARN, "us-east-1"));
    const headers = headersOf(calls[0].init);
    expect(headers.authorization).toBe(`Bearer ${TOKEN}`);
    expect(headers[SESSION_HEADER.toLowerCase()]).toBe(SESSION);
    expect(calls[0].init.redirect).toBe("error");
  });

  it("derives a separate session per thread and reuses it on retry", async () => {
    const { fn, calls } = mockFetch();
    const a = agent(fn);
    for (const threadId of ["t1", "t2", "t1"]) await lastValueFrom(a.run({ ...input(), threadId }).pipe(toArray()));
    const sessions = calls.map((c) => headersOf(c.init)[SESSION_HEADER.toLowerCase()]);
    expect(sessions).toEqual([SESSION, deriveSessionId(SUBJECT, "t2", "blue"), SESSION]);
    expect(sessions[0]).not.toBe(sessions[1]);
  });

  it("fails closed on a run without a threadId", async () => {
    const { fn, calls } = mockFetch();
    await expect(lastValueFrom(agent(fn).run({ ...input(), threadId: "" }))).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });

  it("sends a HITL decision to the callback API first and forwards only the status", async () => {
    const { fn, calls } = mockFetch();
    await lastValueFrom(agent(fn).run(input({ hitlDecision: { action: "hitl.approve", approvalRequestId: APPROVAL }, scenario: "ASI01" })).pipe(toArray()));
    expect(calls.map((c) => c.url)).toEqual([`https://hitl.example.com/prod/approvals/${APPROVAL}/decision`, buildRuntimeUrl(ARN, "us-east-1")]);
    expect(calls[0].init.method).toBe("POST");
    expect(calls[0].init.redirect).toBe("error");
    expect(headersOf(calls[0].init).authorization).toBe(`Bearer ${TOKEN}`);
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ decision: "APPROVE" });
    const body = JSON.parse(String(calls[1].init.body)) as RunAgentInput;
    expect(body.forwardedProps).toEqual({ scenario: "ASI01", hitlResult: { approvalRequestId: APPROVAL, status: "APPROVED" } });
    expect(String(calls[1].init.body)).not.toContain(TOKEN);
  });

  it("maps reject to REJECT", async () => {
    const { fn, calls } = mockFetch();
    await lastValueFrom(agent(fn).run(input({ hitlDecision: { action: "hitl.reject", approvalRequestId: APPROVAL } })).pipe(toArray()));
    expect(JSON.parse(String(calls[0].init.body))).toEqual({ decision: "REJECT" });
  });

  it("fails closed when the HITL API refuses the decision: no run is started", async () => {
    const { fn, calls } = mockFetch(403);
    await expect(lastValueFrom(agent(fn).run(input({ hitlDecision: { action: "hitl.approve", approvalRequestId: APPROVAL } })))).rejects.toThrow(/403/);
    expect(calls).toHaveLength(1);
  });

  it("fails closed when the HITL API is not configured", async () => {
    const { fn, calls } = mockFetch();
    const noHitl = new BedrockAgentCoreRuntimeHttpAgent({ runtimeArn: ARN, region: "us-east-1", bearerToken: TOKEN, subject: SUBJECT, mode: "blue", fetch: fn });
    await expect(lastValueFrom(noHitl.run(input({ hitlDecision: { action: "hitl.approve", approvalRequestId: APPROVAL } })))).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });

  it.each([
    [{ action: "shell.exec", approvalRequestId: APPROVAL }],
    [{ action: "hitl.approve", approvalRequestId: "../../admin" }],
    [{ action: "hitl.approve" }],
    ["approve"],
  ])("rejects a malformed decision %j before any request", (decision) => {
    const { fn, calls } = mockFetch();
    expect(() => agent(fn).run(input({ hitlDecision: decision }))).toThrow();
    expect(calls).toHaveLength(0);
  });

  it("keeps the HITL settings on clone", async () => {
    const { fn, calls } = mockFetch();
    const copy = agent(fn).clone();
    await lastValueFrom(copy.run(input({ hitlDecision: { action: "hitl.approve", approvalRequestId: APPROVAL } })).pipe(toArray()));
    expect(calls[0].url).toContain("/approvals/");
    expect(headersOf(calls[1].init)[SESSION_HEADER.toLowerCase()]).toBe(SESSION);
  });
});
