/**
 * `BedrockAgentCoreRuntimeHttpAgent`: an AG-UI `HttpAgent` that calls the Supervisor on
 * AgentCore Runtime from the server (BFF) only.
 *
 * - URL: `https://bedrock-agentcore.<region>.amazonaws.com/runtimes/<url-encoded ARN>/invocations/`
 *   (the same builder rules as the Python SDK).
 * - Headers: `Authorization: Bearer <Cognito token>` and, per run,
 *   `X-Amzn-Bedrock-AgentCore-Runtime-Session-Id: shield-sess-<uuid>`. Both are added here,
 *   on the server; the browser never sees AWS credentials or the Runtime URL.
 * - HITL: a run whose `forwardedProps.hitlDecision` is `{action, approvalRequestId}` first
 *   sends the decision to the HITL callback API with the user's token. The Step Functions task
 *   token never leaves AWS. The run then continues with `forwardedProps.hitlResult` (status
 *   only) and without the original decision object.
 */

import "server-only";

import { HttpAgent, type HttpAgentConfig } from "@ag-ui/client";
import type { BaseEvent, RunAgentInput } from "@ag-ui/core";
import { defer, from, switchMap, type Observable } from "rxjs";

import { ALLOWED_ACTIONS, type AllowedAction } from "../a2ui/catalog";
import { deriveSessionId, isValidSessionId, type PaneMode } from "./session";

export const SESSION_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id";
const ARN = /^arn:aws(-[a-z]+)?:bedrock-agentcore:[a-z0-9-]+:\d{12}:runtime\/[A-Za-z0-9_-]+$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export function buildRuntimeUrl(runtimeArn: string, region: string): string {
  if (!ARN.test(runtimeArn) || !REGION.test(region)) throw new Error("invalid runtime ARN or region");
  return `https://bedrock-agentcore.${region}.amazonaws.com/runtimes/${encodeURIComponent(runtimeArn)}/invocations/`;
}

export interface RuntimeAgentOptions {
  runtimeArn: string;
  region: string;
  bearerToken: string;
  /** Verified Cognito `sub`; with the run's threadId and the mode it derives the Runtime session. */
  subject: string;
  mode: PaneMode;
  hitlApiUrl?: string;
  fetch?: typeof fetch;
  agentConfig?: Omit<HttpAgentConfig, "url" | "headers" | "fetch">;
}

interface HitlDecision {
  action: AllowedAction;
  approvalRequestId: string;
}

function readDecision(props: unknown): HitlDecision | null {
  if (typeof props !== "object" || props === null || !("hitlDecision" in props)) return null;
  const d = (props as { hitlDecision: unknown }).hitlDecision;
  if (typeof d !== "object" || d === null) throw new Error("invalid HITL decision");
  const { action, approvalRequestId } = d as Record<string, unknown>;
  if (typeof action !== "string" || !(ALLOWED_ACTIONS as readonly string[]).includes(action)) throw new Error("invalid HITL action");
  if (typeof approvalRequestId !== "string" || !UUID.test(approvalRequestId)) throw new Error("invalid approval request id");
  return { action: action as AllowedAction, approvalRequestId };
}

export class BedrockAgentCoreRuntimeHttpAgent extends HttpAgent {
  private hitlApiUrl: string | undefined;
  private bearer: string;
  private fetchImpl: typeof fetch;
  private subject: string;
  private mode: PaneMode;

  constructor(options: RuntimeAgentOptions) {
    if (!options.bearerToken) throw new Error("a bearer token is required");
    if (!options.subject) throw new Error("an authenticated subject is required");
    if (options.mode !== "red" && options.mode !== "blue") throw new Error("mode must be red or blue");
    if (options.hitlApiUrl && !options.hitlApiUrl.startsWith("https://")) throw new Error("HITL API must be https");
    const fetchImpl = options.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
    super({
      ...options.agentConfig,
      url: buildRuntimeUrl(options.runtimeArn, options.region),
      headers: { Authorization: `Bearer ${options.bearerToken}` },
      fetch: (url, init) => fetchImpl(url, { ...init, redirect: "error" }),
    });
    this.hitlApiUrl = options.hitlApiUrl?.replace(/\/+$/, "");
    this.bearer = options.bearerToken;
    this.fetchImpl = fetchImpl;
    this.subject = options.subject;
    this.mode = options.mode;
  }

  /** The Runtime session for a run: derived from the subject, the AG-UI threadId, and the mode. */
  sessionIdFor(threadId: string): string {
    const id = deriveSessionId(this.subject, threadId, this.mode);
    if (!isValidSessionId(id)) throw new Error("session id must be shield-sess-<uuid> (33+ characters)");
    return id;
  }

  /** Adds the session header per run, so concurrent threads of one user never share a session. */
  protected override requestInit(input: RunAgentInput): RequestInit {
    const init = super.requestInit(input);
    const headers = { ...(init.headers as Record<string, string> | undefined), [SESSION_HEADER]: this.sessionIdFor(input.threadId) };
    return { ...init, headers };
  }

  override clone(): BedrockAgentCoreRuntimeHttpAgent {
    const copy = super.clone() as BedrockAgentCoreRuntimeHttpAgent;
    copy.hitlApiUrl = this.hitlApiUrl;
    copy.bearer = this.bearer;
    copy.fetchImpl = this.fetchImpl;
    copy.subject = this.subject;
    copy.mode = this.mode;
    return copy;
  }

  /** Send a HITL decision to the callback API. Returns the new status. Throws on any failure. */
  async submitDecision(decision: HitlDecision): Promise<string> {
    if (!this.hitlApiUrl) throw new Error("HITL API is not configured");
    const response = await this.fetchImpl(`${this.hitlApiUrl}/approvals/${decision.approvalRequestId}/decision`, {
      method: "POST",
      redirect: "error",
      headers: { Authorization: `Bearer ${this.bearer}`, "Content-Type": "application/json" },
      body: JSON.stringify({ decision: decision.action === "hitl.approve" ? "APPROVE" : "REJECT" }),
    });
    if (!response.ok) throw new Error(`HITL decision failed with status ${response.status}`);
    const body = (await response.json()) as { status?: unknown };
    return typeof body.status === "string" ? body.status : "UNKNOWN";
  }

  override run(input: RunAgentInput): Observable<BaseEvent> {
    const decision = readDecision(input.forwardedProps);
    if (!decision) return super.run(input);
    return defer(() => from(this.submitDecision(decision))).pipe(
      switchMap((status) => {
        const { hitlDecision: _removed, ...rest } = (input.forwardedProps ?? {}) as Record<string, unknown>;
        return super.run({ ...input, forwardedProps: { ...rest, hitlResult: { approvalRequestId: decision.approvalRequestId, status } } });
      }),
    );
  }
}
