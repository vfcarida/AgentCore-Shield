import { describe, expect, it } from "vitest";

import { CATALOG_ID } from "@/lib/a2ui/catalog";
import { A2UIError, isA2UISnapshot, parseSurfaceContent } from "@/lib/a2ui/parser";

import { approvalComponents, approvalContent, approvalData, content, SURFACE_ID } from "./fixtures";

const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (err) {
    if (err instanceof A2UIError) return err.code;
    throw err;
  }
  throw new Error("expected A2UIError");
};

describe("parseSurfaceContent", () => {
  it("parses the HITL approval surface with a server-bound diff", () => {
    const surface = parseSurfaceContent(approvalContent());
    expect(surface.surfaceId).toBe(SURFACE_ID);
    expect(surface.deleted).toBe(false);
    expect(surface.root?.type).toBe("Card");
    expect(surface.root?.children.map((c) => c.type)).toEqual(["Text", "DiffTable", "Row"]);
    const buttons = surface.root?.children[2].children ?? [];
    expect(buttons.map((b) => b.action)).toEqual(["hitl.approve", "hitl.reject"]);
    expect(surface.dataModel["/serverVerifiedDiff"]).toEqual([{ field: "refunded", before: "0.00 USD", after: "900.00 USD" }]);
  });

  it("parses a lone deleteSurface", () => {
    const surface = parseSurfaceContent({ version: "1.0", messages: [{ deleteSurface: { surfaceId: "s1" } }] });
    expect(surface).toEqual({ surfaceId: "s1", root: null, dataModel: {}, deleted: true });
  });

  it.each([
    ["markup in a text prop", [{ id: "root", component: "Text", text: "<img src=x onerror=alert(1)>" }], "a2ui.markup_rejected"],
    ["a javascript: URL", [{ id: "root", component: "Text", text: "javascript:alert(1)" }], "a2ui.markup_rejected"],
    ["an HTML entity", [{ id: "root", component: "Text", text: "&#60;script" }], "a2ui.markup_rejected"],
    ["the deprecated themeprimaryColor", [{ id: "root", component: "Text", text: "hi", themeprimaryColor: "#f00" }], "a2ui.forbidden_key"],
    ["primaryColor", [{ id: "root", component: "Card", primaryColor: "#f00" }], "a2ui.forbidden_key"],
    ["dangerouslySetInnerHTML", [{ id: "root", component: "Text", dangerouslySetInnerHTML: { __html: "x" } }], "a2ui.forbidden_key"],
    ["an event handler key", [{ id: "root", component: "Button", label: "x", action: "hitl.approve", onClick: "x" }], "a2ui.forbidden_key"],
    ["an unknown component", [{ id: "root", component: "Iframe", src: "https://example.com" }], "a2ui.component_not_in_catalog"],
    ["an inherited name as component", [{ id: "root", component: "toString" }], "a2ui.component_not_in_catalog"],
    ["an unknown prop", [{ id: "root", component: "Text", text: "x", href: "https://example.com" }], "a2ui.prop_not_in_catalog"],
    ["a bad enum value", [{ id: "root", component: "Badge", label: "x", tone: "neon" }], "a2ui.bad_enum_value"],
    ["a Button without an action", [{ id: "root", component: "Button", label: "x" }], "a2ui.button_needs_action"],
    ["an action outside the allowlist", [{ id: "root", component: "Button", label: "x", action: "shell.exec" }], "a2ui.action_not_allowed"],
    ["literal DiffTable rows", [{ id: "root", component: "DiffTable", rows: "a,b,c" }], "a2ui.rows_must_be_bound"],
    ["children on a leaf", [{ id: "root", component: "Text", text: "x", children: ["c"] }, { id: "c", component: "Text", text: "y" }], "a2ui.children_not_allowed"],
    ["a missing root", [{ id: "top", component: "Text", text: "x" }], "a2ui.root_required"],
    ["an orphan component", [{ id: "root", component: "Text", text: "x" }, { id: "lost", component: "Text", text: "y" }], "a2ui.orphan_component"],
    ["a cycle", [{ id: "root", component: "Card", children: ["row"] }, { id: "row", component: "Row", children: ["root"] }], "a2ui.child_type_not_allowed"],
    ["a duplicate id", [{ id: "root", component: "Card", children: [] }, { id: "root", component: "Text", text: "x" }], "a2ui.duplicate_id"],
    ["a non-string prop", [{ id: "root", component: "Text", text: 42 }], "a2ui.bad_prop_value"],
  ])("rejects %s", (_name, components, expected) => {
    expect(code(() => parseSurfaceContent(content(components as unknown[])))).toBe(expected);
  });

  it("rejects a binding to a path the data model does not hold", () => {
    expect(code(() => parseSurfaceContent(content(approvalComponents())))).toBe("a2ui.bound_path_missing");
  });

  it("rejects a text binding that points at diff rows", () => {
    const components = [{ id: "root", component: "Text", text: { "@path": "/serverVerifiedDiff" } }];
    expect(code(() => parseSurfaceContent(content(components, approvalData())))).toBe("a2ui.bound_value_type");
  });

  it("rejects diff rows with extra fields", () => {
    const data = { "/serverVerifiedDiff": [{ field: "a", before: "b", after: "c", html: "x" }] };
    expect(code(() => parseSurfaceContent(content(approvalComponents(), data)))).toBe("a2ui.forbidden_key");
    const extra = { "/serverVerifiedDiff": [{ field: "a", before: "b", after: "c", note: "x" }] };
    expect(code(() => parseSurfaceContent(content(approvalComponents(), extra)))).toBe("a2ui.bad_diff_row");
  });

  it("rejects malformed bindings", () => {
    const components = [{ id: "root", component: "Text", text: { "@path": "/../etc", extra: 1 } }];
    expect(code(() => parseSurfaceContent(content(components)))).toBe("a2ui.bad_binding");
  });

  it("rejects a foreign catalog", () => {
    const raw = approvalContent() as { messages: { createSurface?: { catalogId: string } }[] };
    raw.messages[0].createSurface!.catalogId = "https://a2ui.org/specification/basic_catalog.json";
    expect(code(() => parseSurfaceContent(raw))).toBe("a2ui.catalog_mismatch");
  });

  it("rejects envelopes that do not start with createSurface", () => {
    const raw = approvalContent() as { messages: unknown[] };
    raw.messages.shift();
    expect(code(() => parseSurfaceContent(raw))).toBe("a2ui.create_first");
  });

  it("rejects two surfaces in one snapshot", () => {
    const raw = approvalContent() as { messages: unknown[] };
    raw.messages.push({ updateDataModel: { surfaceId: "other", path: "/x", value: "y" } });
    expect(code(() => parseSurfaceContent(raw))).toBe("a2ui.mixed_surfaces");
  });

  it("rejects a deleteSurface mixed with other messages", () => {
    const raw = approvalContent() as { messages: unknown[] };
    raw.messages.push({ deleteSurface: { surfaceId: SURFACE_ID } });
    expect(code(() => parseSurfaceContent(raw))).toBe("a2ui.bad_delete");
  });

  it("rejects unknown envelopes and versions", () => {
    expect(code(() => parseSurfaceContent({ version: "0.8", messages: [] }))).toBe("a2ui.bad_content");
    const raw = { version: "1.0", messages: [{ beginRendering: { surfaceId: "s" } }] };
    expect(code(() => parseSurfaceContent(raw))).toBe("a2ui.bad_envelope");
    const v09 = { version: "1.0", messages: [{ version: "0.9", createSurface: { surfaceId: "s", catalogId: CATALOG_ID } }] };
    expect(code(() => parseSurfaceContent(v09))).toBe("a2ui.bad_version");
  });

  it("rejects a JSON-parsed __proto__ key", () => {
    const raw = JSON.parse(`{"version":"1.0","messages":[{"deleteSurface":{"surfaceId":"s","__proto__":{"x":1}}}]}`);
    expect(code(() => parseSurfaceContent(raw))).toBe("a2ui.forbidden_key");
  });

  it("rejects excessive nesting", () => {
    let deep: unknown = "x";
    for (let i = 0; i < 20; i += 1) deep = { a: deep };
    expect(code(() => parseSurfaceContent({ version: "1.0", messages: [deep] }))).toBe("a2ui.too_deep");
  });
});

describe("isA2UISnapshot", () => {
  it("matches only ACTIVITY_SNAPSHOT with activityType a2ui-surface", () => {
    expect(isA2UISnapshot({ type: "ACTIVITY_SNAPSHOT", activityType: "a2ui-surface" })).toBe(true);
    expect(isA2UISnapshot({ type: "ACTIVITY_SNAPSHOT", activityType: "progress" })).toBe(false);
    expect(isA2UISnapshot({ type: "CUSTOM", activityType: "a2ui-surface" })).toBe(false);
  });
});
