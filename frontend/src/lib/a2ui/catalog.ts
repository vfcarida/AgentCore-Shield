/**
 * The A2UI 1.0 component catalog the Playground renders. Anything outside it is rejected.
 *
 * Each entry lists the properties a component may carry, which of them may be bound to the
 * server-side data model with `{"@path": "/pointer"}`, and which child types it accepts.
 */

export const CATALOG_ID = "agentcore-shield/playground-catalog/1.0";

export type ComponentType = "Card" | "Text" | "DiffTable" | "Badge" | "Row" | "Button";

export interface ComponentSpec {
  /** Literal string properties. */
  readonly props: readonly string[];
  /** Properties that must be (or may be) a data binding instead of a literal. */
  readonly bindable: readonly string[];
  /** Child component types. Empty means the component is a leaf. */
  readonly children: readonly ComponentType[];
}

const LEAVES: readonly ComponentType[] = ["Text", "DiffTable", "Badge", "Button"];

export const CATALOG: Readonly<Record<ComponentType, ComponentSpec>> = {
  Card: { props: ["title"], bindable: ["title"], children: [...LEAVES, "Row"] },
  Row: { props: [], bindable: [], children: LEAVES },
  Text: { props: ["text", "variant"], bindable: ["text"], children: [] },
  DiffTable: { props: ["rows"], bindable: ["rows"], children: [] },
  Badge: { props: ["label", "tone"], bindable: ["label"], children: [] },
  Button: { props: ["label", "action", "style"], bindable: [], children: [] },
};

/** Actions a Button may dispatch. They start a new run; they never call renderer functions. */
export const ALLOWED_ACTIONS = ["hitl.approve", "hitl.reject"] as const;
export type AllowedAction = (typeof ALLOWED_ACTIONS)[number];

export const ENUMS: Readonly<Record<string, readonly string[]>> = {
  variant: ["body", "caption", "heading", "mono"],
  tone: ["neutral", "info", "success", "warning", "danger"],
  style: ["primary", "danger", "neutral"],
};

/** Keys that are refused at any depth: deprecated theming and anything that smells of markup or handlers. */
export const FORBIDDEN_KEYS = new Set([
  "theme",
  "primaryColor",
  "themeprimaryColor",
  "html",
  "innerHTML",
  "dangerouslySetInnerHTML",
  "script",
  "style_raw",
  "__proto__",
  "constructor",
  "prototype",
]);

export const LIMITS = {
  maxComponents: 64,
  maxDepth: 8,
  maxString: 2000,
  maxJsonDepth: 12,
  maxMessages: 64,
  maxDiffRows: 50,
} as const;
