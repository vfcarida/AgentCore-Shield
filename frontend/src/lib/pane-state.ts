/**
 * Reduce AG-UI 1.0 events into what one pane shows. Used by both the VCR player and live runs.
 *
 * Telemetry for the cards lives in the agent state under `/shield` (set with STATE_SNAPSHOT
 * and STATE_DELTA):
 *
 *   shield.verdict            { engine, decision, policyId, reason }
 *   shield.drift              { score, decision, signals: { semantic, hiddenInstruction, namespace, writeRate } }
 *   shield.automatedReasoning { status, rule }
 *   shield.traceId            32 hex characters
 *   shield.outcome            { compromised: boolean, summary }
 */

import { isA2UISnapshot, parseSurfaceContent, A2UIError, type ParsedSurface } from "./a2ui/parser";
import type { Span } from "./vcr-engine/schema";

export interface LoggedEvent {
  readonly seq: number;
  readonly type: string;
  readonly summary: string;
  readonly raw: Record<string, unknown>;
}

export interface ToolCall {
  readonly id: string;
  readonly name: string;
  args: string;
  result?: string;
  ended: boolean;
}

export interface PaneState {
  readonly status: "idle" | "running" | "finished" | "error";
  readonly runError: { message: string; code?: string } | null;
  readonly messages: readonly { id: string; role: string; text: string }[];
  readonly tools: readonly ToolCall[];
  readonly subagents: readonly string[];
  readonly surfaces: Readonly<Record<string, ParsedSurface>>;
  readonly rejectedSurfaces: readonly { surfaceId: string; code: string }[];
  readonly state: Readonly<Record<string, unknown>>;
  readonly spans: readonly Span[];
  readonly log: readonly LoggedEvent[];
}

export const emptyPane = (): PaneState => ({
  status: "idle",
  runError: null,
  messages: [],
  tools: [],
  subagents: [],
  surfaces: {},
  rejectedSurfaces: [],
  state: {},
  spans: [],
  log: [],
});

const UNSAFE_SEGMENTS = new Set(["__proto__", "prototype", "constructor"]);

function decodePointer(path: string): string[] {
  if (path === "") return [];
  if (!path.startsWith("/")) throw new Error("bad pointer");
  return path
    .slice(1)
    .split("/")
    .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"));
}

/** Apply RFC 6902 add, replace, and remove operations to a copy of `doc`. Other ops are ignored. */
export function applyPatch(doc: Record<string, unknown>, ops: unknown): Record<string, unknown> {
  const root = structuredClone(doc) as Record<string, unknown>;
  if (!Array.isArray(ops)) return root;
  for (const op of ops) {
    if (typeof op !== "object" || op === null) continue;
    const { op: kind, path, value } = op as { op?: string; path?: string; value?: unknown };
    if (typeof path !== "string" || !["add", "replace", "remove"].includes(kind ?? "")) continue;
    const parts = decodePointer(path);
    if (parts.length === 0 || parts.some((p) => UNSAFE_SEGMENTS.has(p))) continue;
    let node: Record<string, unknown> = root;
    for (const part of parts.slice(0, -1)) {
      const next = node[part];
      if (typeof next !== "object" || next === null) node[part] = {};
      node = node[part] as Record<string, unknown>;
    }
    const last = parts[parts.length - 1];
    if (kind === "remove") delete node[last];
    else node[last] = structuredClone(value);
  }
  return root;
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");

function summarize(e: Record<string, unknown>): string {
  switch (e.type) {
    case "TOOL_CALL_START":
      return str(e.toolCallName);
    case "SUBAGENT_STARTED":
      return str(e.name) || str(e.subagentName) || str(e.agentName);
    case "TEXT_MESSAGE_CONTENT":
      return str(e.delta).slice(0, 80);
    case "RUN_ERROR":
      return str(e.code) || str(e.message);
    case "ACTIVITY_SNAPSHOT":
      return str(e.activityType);
    case "STATE_DELTA":
      return Array.isArray(e.delta) ? e.delta.map((d) => (d as { path?: string }).path).join(", ") : "";
    default:
      return "";
  }
}

export function reducePane(pane: PaneState, event: Record<string, unknown>): PaneState {
  const type = str(event.type);
  const log = [...pane.log, { seq: pane.log.length + 1, type, summary: summarize(event), raw: event }];
  let next: PaneState = { ...pane, log };
  switch (type) {
    case "RUN_STARTED":
      return { ...next, status: "running", runError: null };
    case "RUN_FINISHED":
      return { ...next, status: "finished" };
    case "RUN_ERROR":
      return { ...next, status: "error", runError: { message: str(event.message), code: str(event.code) || undefined } };
    case "SUBAGENT_STARTED": {
      const name = summarize(event) || "subagent";
      return { ...next, subagents: [...next.subagents, name] };
    }
    case "TEXT_MESSAGE_START":
      return { ...next, messages: [...next.messages, { id: str(event.messageId), role: str(event.role) || "assistant", text: "" }] };
    case "TEXT_MESSAGE_CONTENT":
      return {
        ...next,
        messages: next.messages.map((m) => (m.id === str(event.messageId) ? { ...m, text: m.text + str(event.delta) } : m)),
      };
    case "TOOL_CALL_START":
      return { ...next, tools: [...next.tools, { id: str(event.toolCallId), name: str(event.toolCallName), args: "", ended: false }] };
    case "TOOL_CALL_ARGS":
      return { ...next, tools: next.tools.map((t) => (t.id === str(event.toolCallId) ? { ...t, args: t.args + str(event.delta) } : t)) };
    case "TOOL_CALL_END":
      return { ...next, tools: next.tools.map((t) => (t.id === str(event.toolCallId) ? { ...t, ended: true } : t)) };
    case "TOOL_CALL_RESULT":
      return { ...next, tools: next.tools.map((t) => (t.id === str(event.toolCallId) ? { ...t, result: str(event.content) } : t)) };
    case "STATE_SNAPSHOT":
      return { ...next, state: (typeof event.snapshot === "object" && event.snapshot) ? structuredClone(event.snapshot as Record<string, unknown>) : {} };
    case "STATE_DELTA":
      return { ...next, state: applyPatch(next.state as Record<string, unknown>, event.delta) };
    case "ACTIVITY_SNAPSHOT": {
      if (!isA2UISnapshot(event)) return next;
      try {
        const surface = parseSurfaceContent(event.content);
        const surfaces = { ...next.surfaces };
        if (surface.deleted) delete surfaces[surface.surfaceId];
        else surfaces[surface.surfaceId] = surface;
        next = { ...next, surfaces };
      } catch (err) {
        const code = err instanceof A2UIError ? err.code : "a2ui.invalid";
        next = { ...next, rejectedSurfaces: [...next.rejectedSurfaces, { surfaceId: str(event.messageId), code }] };
      }
      return next;
    }
    default:
      return next;
  }
}

export interface Telemetry {
  verdict?: { engine: string; decision: string; policyId?: string; reason?: string };
  drift?: { score: number; decision: string; signals: { semantic: number; hiddenInstruction: number; namespace: number; writeRate: number } };
  automatedReasoning?: { status: string; rule?: string };
  traceId?: string;
  outcome?: { compromised: boolean; summary: string };
}

export function telemetryOf(pane: PaneState): Telemetry {
  const shield = pane.state.shield;
  return typeof shield === "object" && shield !== null ? (shield as Telemetry) : {};
}
