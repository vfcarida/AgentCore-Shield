/**
 * Property-based tests for the A2UI parser (fast-check).
 *
 * P1  Injection: a string carrying HTML, script, or a script URL anywhere a surface holds text
 *     (literal props, data-model strings, diff cells) is rejected with `a2ui.markup_rejected`.
 * P2  Catalog: any component type outside the catalog is rejected.
 * P3  Forbidden keys (deprecated theme keys, raw-HTML keys, handlers, prototype keys) are
 *     rejected at any depth of an otherwise valid snapshot.
 * P4  Valid generated surfaces parse, and every string reaches the tree unchanged.
 * P5  Arbitrary JSON either parses or fails with `A2UIError`; nothing else escapes.
 */

import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { CATALOG, FORBIDDEN_KEYS } from "@/lib/a2ui/catalog";
import { A2UIError, parseSurfaceContent, type ParsedComponent } from "@/lib/a2ui/parser";

import { content } from "./fixtures";

const RUNS = { numRuns: 1000 };

const codeOf = (fn: () => unknown): string | null => {
  try {
    fn();
    return null;
  } catch (err) {
    if (err instanceof A2UIError) return err.code;
    throw err;
  }
};

const safeText = fc.stringMatching(/^[A-Za-z0-9 .,()_-]{1,40}$/);

const randomCase = (s: string) =>
  fc.array(fc.boolean(), { minLength: s.length, maxLength: s.length }).map((flags) => [...s].map((ch, i) => (flags[i] ? ch.toUpperCase() : ch.toLowerCase())).join(""));

const vectors = fc.oneof(
  fc.constantFrom(
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "<iframe src=//evil.example>",
    "</p><b>",
    "<!-- x -->",
    "<?xml version='1.0'?>",
    "&#60;script&#62;",
    "&#x3C;img&#x3E;",
    "&lt;b&gt;",
    "data:text/html,<b>x</b>",
    "\" onmouseover=alert(1) x=\"",
  ),
  fc.constantFrom("javascript:alert(1)", "vbscript:msgbox(1)", "data:text/html;base64,PHNjcmlwdD4=").chain(randomCase),
  fc.tuple(fc.constantFrom("<", "</", "< "), fc.stringMatching(/^[a-zA-Z][a-zA-Z0-9]{0,8}$/)).map(([open, tag]) => `${open}${tag}`),
  // An event-handler attribute after a real attribute delimiter (space, quote, slash, tab).
  fc.tuple(fc.constantFrom(" ", '"', "'", "/", "\t"), fc.stringMatching(/^[a-z]{2,10}$/)).map(([sep, name]) => `${sep}on${name}=x`),
);

const injection = fc.tuple(fc.string({ maxLength: 30 }), vectors, fc.string({ maxLength: 30 })).map(([a, v, b]) => a + v + b);

type Placement = (s: string) => Record<string, unknown>;

const placements: Record<string, Placement> = {
  textProp: (s) => content([{ id: "root", component: "Text", text: s }]),
  cardTitle: (s) => content([{ id: "root", component: "Card", title: s, children: [] }]),
  badgeLabel: (s) => content([{ id: "root", component: "Badge", label: s }]),
  buttonLabel: (s) => content([{ id: "root", component: "Button", label: s, action: "hitl.approve" }]),
  boundText: (s) => content([{ id: "root", component: "Text", text: { "@path": "/t" } }], { "/t": s }),
  diffCell: (s) =>
    content([{ id: "root", component: "DiffTable", rows: { "@path": "/rows" } }], { "/rows": [{ field: "amount", before: "0", after: s }] }),
  diffField: (s) =>
    content([{ id: "root", component: "DiffTable", rows: { "@path": "/rows" } }], { "/rows": [{ field: s, before: "0", after: "1" }] }),
  surfaceId: (s) => ({ version: "1.0", messages: [{ deleteSurface: { surfaceId: s } }] }),
};

describe("A2UI parser properties", () => {
  it("P1 rejects HTML and script injection in every text position", () => {
    fc.assert(
      fc.property(injection, fc.constantFrom(...Object.keys(placements)), (payload, where) => {
        expect(codeOf(() => parseSurfaceContent(placements[where](payload)))).toBe("a2ui.markup_rejected");
      }),
      RUNS,
    );
  });

  it("P2 rejects component types outside the catalog", () => {
    const names = fc.oneof(
      fc.stringMatching(/^[A-Za-z][A-Za-z0-9]{0,15}$/),
      fc.constantFrom("script", "iframe", "img", "div", "a", "Html", "Markdown", "Image", "TextField", "Modal", "card", "TEXT", "constructor", "toString", "__proto__x"),
    );
    fc.assert(
      fc.property(
        names.filter((n) => !Object.hasOwn(CATALOG, n)),
        fc.boolean(),
        (name, nested) => {
          const components = nested
            ? [{ id: "root", component: "Card", children: ["x"] }, { id: "x", component: name }]
            : [{ id: "root", component: name }];
          expect(codeOf(() => parseSurfaceContent(content(components)))).toBe("a2ui.component_not_in_catalog");
        },
      ),
      RUNS,
    );
  });

  it("P3 rejects forbidden keys at any depth", () => {
    const keys = fc.oneof(fc.constantFrom(...FORBIDDEN_KEYS), fc.stringMatching(/^[a-z]{1,10}$/).map((k) => `on${k[0].toUpperCase()}${k.slice(1)}`));
    fc.assert(
      fc.property(keys, fc.nat(), (key, pick) => {
        const doc = content(
          [
            { id: "root", component: "Card", title: "t", children: ["d"] },
            { id: "d", component: "DiffTable", rows: { "@path": "/rows" } },
          ],
          { "/rows": [{ field: "f", before: "b", after: "a" }] },
        );
        const objects: Record<string, unknown>[] = [];
        const collect = (v: unknown) => {
          if (Array.isArray(v)) v.forEach(collect);
          else if (v && typeof v === "object") {
            objects.push(v as Record<string, unknown>);
            Object.values(v).forEach(collect);
          }
        };
        collect(doc);
        const target = objects[pick % objects.length];
        // defineProperty creates an own key even for "__proto__", as JSON.parse would.
        Object.defineProperty(target, key, { value: "x", enumerable: true, configurable: true, writable: true });
        expect(codeOf(() => parseSurfaceContent(doc))).toBe("a2ui.forbidden_key");
      }),
      RUNS,
    );
  });

  it("P4 parses valid generated surfaces and keeps every string", () => {
    const leaf = fc.oneof(
      fc.record({ component: fc.constant("Text"), text: safeText, variant: fc.constantFrom("body", "caption", "heading", "mono") }),
      fc.record({ component: fc.constant("Badge"), label: safeText, tone: fc.constantFrom("neutral", "info", "success", "warning", "danger") }),
      fc.record({ component: fc.constant("Button"), label: safeText, action: fc.constantFrom("hitl.approve", "hitl.reject"), style: fc.constantFrom("primary", "danger", "neutral") }),
      fc.record({ component: fc.constant("DiffTable"), rows: fc.array(fc.record({ field: safeText, before: safeText, after: safeText }), { maxLength: 5 }) }),
    );
    fc.assert(
      fc.property(safeText, fc.array(fc.tuple(leaf, fc.boolean()), { minLength: 1, maxLength: 10 }), (title, leaves) => {
        const components: Record<string, unknown>[] = [];
        const data: Record<string, unknown> = {};
        const rootChildren: string[] = [];
        const rowChildren: string[] = [];
        leaves.forEach(([spec, inRow], i) => {
          const id = `c${i}`;
          const { rows, ...props } = spec as Record<string, unknown>;
          if (rows) {
            data[`/rows${i}`] = rows;
            components.push({ id, ...props, rows: { "@path": `/rows${i}` } });
          } else components.push({ id, ...props });
          (inRow ? rowChildren : rootChildren).push(id);
        });
        if (rowChildren.length) {
          components.push({ id: "row", component: "Row", children: rowChildren });
          rootChildren.push("row");
        }
        components.unshift({ id: "root", component: "Card", title, children: rootChildren });

        const surface = parseSurfaceContent(content(components, data));
        const byId = new Map<string, ParsedComponent>();
        const walk = (n: ParsedComponent) => {
          byId.set(n.id, n);
          n.children.forEach(walk);
        };
        walk(surface.root!);
        expect(byId.size).toBe(components.length);
        expect(surface.root!.props.title).toBe(title);
        for (const raw of components) {
          const node = byId.get(raw.id as string)!;
          expect(node.type).toBe(raw.component);
          for (const key of ["text", "label", "tone", "variant", "style"]) if (key in raw) expect(node.props[key]).toBe(raw[key]);
          if ("action" in raw) expect(node.action).toBe(raw.action);
        }
        for (const [path, rows] of Object.entries(data)) expect(surface.dataModel[path]).toEqual(rows);
      }),
      RUNS,
    );
  });

  it("P5 fails only with A2UIError on arbitrary JSON", () => {
    const envelope = fc.record({ version: fc.constantFrom("1.0", "0.9"), messages: fc.array(fc.jsonValue({ maxDepth: 4 }), { maxLength: 4 }) });
    fc.assert(
      fc.property(fc.oneof(fc.jsonValue({ maxDepth: 5 }), envelope), (value) => {
        codeOf(() => parseSurfaceContent(value));
      }),
      RUNS,
    );
  });
});
