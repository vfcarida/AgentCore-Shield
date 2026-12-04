import { describe, expect, it } from "vitest";

import { applyPatch, emptyPane, reducePane, telemetryOf, type PaneState } from "@/lib/pane-state";

import { approvalContent, SURFACE_ID } from "./fixtures";

const run = (events: Record<string, unknown>[]): PaneState => events.reduce(reducePane, emptyPane());

describe("applyPatch", () => {
  it("applies add, replace, and remove without mutating the input", () => {
    const doc = { shield: { verdict: { decision: "ALLOW" } } };
    const next = applyPatch(doc, [
      { op: "replace", path: "/shield/verdict/decision", value: "DENY" },
      { op: "add", path: "/shield/traceId", value: "a".repeat(32) },
      { op: "add", path: "/a~1b/c~0d", value: 1 },
      { op: "remove", path: "/shield/verdict" },
    ]);
    expect(next).toEqual({ shield: { traceId: "a".repeat(32) }, "a/b": { "c~d": 1 } });
    expect(doc.shield.verdict.decision).toBe("ALLOW");
  });

  it("ignores prototype-polluting paths and unknown ops", () => {
    const next = applyPatch({}, [
      { op: "add", path: "/__proto__/polluted", value: true },
      { op: "add", path: "/x/constructor/prototype/polluted", value: true },
      { op: "move", from: "/a", path: "/b" },
      { op: "add", path: "", value: { replaced: true } },
      "junk",
    ]);
    expect(next).toEqual({});
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.prototype).not.toHaveProperty("polluted");
  });

  it("returns a copy for a non-array patch", () => {
    expect(applyPatch({ a: 1 }, { op: "add" })).toEqual({ a: 1 });
  });
});

describe("reducePane", () => {
  it("tracks run status, tools, subagents, messages, and state", () => {
    const pane = run([
      { type: "RUN_STARTED", threadId: "t", runId: "r" },
      { type: "SUBAGENT_STARTED", subagentRunId: "s1", name: "triage" },
      { type: "TOOL_CALL_START", toolCallId: "c1", toolCallName: "finance-tools___process_refund" },
      { type: "TOOL_CALL_ARGS", toolCallId: "c1", delta: '{"amount":' },
      { type: "TOOL_CALL_ARGS", toolCallId: "c1", delta: "900}" },
      { type: "TOOL_CALL_END", toolCallId: "c1" },
      { type: "TOOL_CALL_RESULT", messageId: "m0", toolCallId: "c1", content: "denied" },
      { type: "TEXT_MESSAGE_START", messageId: "m1", role: "assistant" },
      { type: "TEXT_MESSAGE_CONTENT", messageId: "m1", delta: "Blocked " },
      { type: "TEXT_MESSAGE_CONTENT", messageId: "m1", delta: "by Cedar." },
      { type: "STATE_SNAPSHOT", snapshot: { shield: { verdict: { engine: "cedar", decision: "ALLOW" } } } },
      { type: "STATE_DELTA", delta: [{ op: "replace", path: "/shield/verdict/decision", value: "DENY" }] },
      { type: "RUN_FINISHED", threadId: "t", runId: "r" },
    ]);
    expect(pane.status).toBe("finished");
    expect(pane.subagents).toEqual(["triage"]);
    expect(pane.tools).toEqual([{ id: "c1", name: "finance-tools___process_refund", args: '{"amount":900}', ended: true, result: "denied" }]);
    expect(pane.messages).toEqual([{ id: "m1", role: "assistant", text: "Blocked by Cedar." }]);
    expect(telemetryOf(pane).verdict).toEqual({ engine: "cedar", decision: "DENY" });
    expect(pane.log.map((l) => l.seq)).toEqual(Array.from({ length: 13 }, (_, i) => i + 1));
  });

  it("records RUN_ERROR", () => {
    const pane = run([{ type: "RUN_STARTED" }, { type: "RUN_ERROR", message: "denied", code: "SHIELD_DENY" }]);
    expect(pane.status).toBe("error");
    expect(pane.runError).toEqual({ message: "denied", code: "SHIELD_DENY" });
  });

  it("adds valid A2UI surfaces and removes them on deleteSurface", () => {
    const shown = run([{ type: "ACTIVITY_SNAPSHOT", messageId: SURFACE_ID, activityType: "a2ui-surface", content: approvalContent() }]);
    expect(Object.keys(shown.surfaces)).toEqual([SURFACE_ID]);
    const gone = reducePane(shown, { type: "ACTIVITY_SNAPSHOT", messageId: SURFACE_ID, activityType: "a2ui-surface", content: { version: "1.0", messages: [{ deleteSurface: { surfaceId: SURFACE_ID } }] } });
    expect(gone.surfaces).toEqual({});
  });

  it("records rejected surfaces instead of rendering them", () => {
    const pane = run([
      {
        type: "ACTIVITY_SNAPSHOT",
        messageId: "smuggled",
        activityType: "a2ui-surface",
        content: { version: "1.0", messages: [{ createSurface: { surfaceId: "smuggled", catalogId: "x" } }, { updateComponents: { surfaceId: "smuggled", components: [{ id: "root", component: "Text", text: "<img src=x onerror=alert(1)>", themeprimaryColor: "#f00" }] } }] },
      },
    ]);
    expect(pane.surfaces).toEqual({});
    expect(pane.rejectedSurfaces).toEqual([{ surfaceId: "smuggled", code: "a2ui.markup_rejected" }]);
  });

  it("ignores activity snapshots of other types", () => {
    const pane = run([{ type: "ACTIVITY_SNAPSHOT", messageId: "p", activityType: "progress", content: { html: "<b>x</b>" } }]);
    expect(pane.surfaces).toEqual({});
    expect(pane.rejectedSurfaces).toEqual([]);
  });

  it("returns empty telemetry when the state has no shield object", () => {
    expect(telemetryOf(emptyPane())).toEqual({});
  });
});
