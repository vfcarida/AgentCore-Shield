/**
 * Strict A2UI 1.0 parser for `ACTIVITY_SNAPSHOT` events with `activityType: "a2ui-surface"`.
 *
 * The parser turns untrusted JSON into a validated surface tree, or throws `A2UIError` with a
 * stable code. It never produces HTML: the renderer only maps catalog components to React
 * elements, and every string is rendered as text. Even so, strings that look like markup or
 * script URLs are refused here, so an attack payload never reaches the screen as a value.
 */

import { ALLOWED_ACTIONS, CATALOG, CATALOG_ID, ENUMS, FORBIDDEN_KEYS, LIMITS, type AllowedAction, type ComponentType } from "./catalog";

export class A2UIError extends Error {
  constructor(public readonly code: string) {
    super(code);
    this.name = "A2UIError";
  }
}

export const A2UI_VERSION = "1.0";
export const ACTIVITY_TYPE = "a2ui-surface";

const ID = /^[A-Za-z0-9_-]{1,64}$/;
const POINTER = /^(\/[A-Za-z0-9_-]{1,64}){1,8}$/;
const MARKUP = /<\s*[a-zA-Z!/?]|&#|&[a-z]+;|javascript\s*:|data\s*:\s*text\/html|vbscript\s*:|\bon[a-z]+\s*=/i;
const ENVELOPES = ["createSurface", "updateComponents", "updateDataModel", "deleteSurface"] as const;

export interface DiffRow {
  readonly field: string;
  readonly before: string;
  readonly after: string;
}

export type Value = string | readonly DiffRow[];

export interface Binding {
  readonly path: string;
}

export interface ParsedComponent {
  readonly id: string;
  readonly type: ComponentType;
  readonly props: Readonly<Record<string, string | Binding>>;
  readonly action?: AllowedAction;
  readonly children: readonly ParsedComponent[];
}

export interface ParsedSurface {
  readonly surfaceId: string;
  readonly root: ParsedComponent | null;
  readonly dataModel: Readonly<Record<string, Value>>;
  readonly deleted: boolean;
}

const fail = (code: string): never => {
  throw new A2UIError(code);
};

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Reject forbidden keys, markup-like strings, non-JSON values, and excessive depth anywhere in `value`. */
export function scan(value: unknown, depth = 0): void {
  if (depth > LIMITS.maxJsonDepth) fail("a2ui.too_deep");
  if (typeof value === "string") {
    if (value.length > LIMITS.maxString) fail("a2ui.string_too_long");
    if (MARKUP.test(value)) fail("a2ui.markup_rejected");
    return;
  }
  if (value === null || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail("a2ui.bad_number");
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) scan(item, depth + 1);
    return;
  }
  if (isRecord(value)) {
    if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) fail("a2ui.bad_value_type");
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_KEYS.has(key) || /^on[A-Z]/.test(key)) fail("a2ui.forbidden_key");
      scan(value[key], depth + 1);
    }
    return;
  }
  fail("a2ui.bad_value_type");
}

function binding(value: unknown): Binding | null {
  if (!isRecord(value) || !("@path" in value)) return null;
  const keys = Object.keys(value);
  if (keys.length !== 1 || typeof value["@path"] !== "string" || !POINTER.test(value["@path"])) fail("a2ui.bad_binding");
  return { path: value["@path"] as string };
}

interface RawComponent {
  id: string;
  type: ComponentType;
  props: Record<string, string | Binding>;
  action?: AllowedAction;
  children: string[];
}

function readComponent(raw: unknown): RawComponent {
  if (!isRecord(raw)) return fail("a2ui.bad_component");
  const id = raw.id;
  if (typeof id !== "string" || !ID.test(id)) fail("a2ui.bad_component_id");
  const type = raw.component;
  if (typeof type !== "string" || !Object.hasOwn(CATALOG, type)) fail("a2ui.component_not_in_catalog");
  const spec = CATALOG[type as ComponentType];
  const props: Record<string, string | Binding> = {};
  let action: AllowedAction | undefined;
  for (const [key, value] of Object.entries(raw)) {
    if (key === "id" || key === "component") continue;
    if (key === "children") {
      if (!Array.isArray(value) || value.some((c) => typeof c !== "string")) fail("a2ui.bad_children");
      if ((value as unknown[]).length && spec.children.length === 0) fail("a2ui.children_not_allowed");
      continue;
    }
    if (!spec.props.includes(key)) fail("a2ui.prop_not_in_catalog");
    const bound = binding(value);
    if (bound) {
      if (!spec.bindable.includes(key)) fail("a2ui.binding_not_allowed");
      props[key] = bound;
      continue;
    }
    if (typeof value !== "string") fail("a2ui.bad_prop_value");
    if (key === "rows") fail("a2ui.rows_must_be_bound");
    if (key in ENUMS && !ENUMS[key].includes(value as string)) fail("a2ui.bad_enum_value");
    if (key === "action") {
      if (!(ALLOWED_ACTIONS as readonly string[]).includes(value as string)) fail("a2ui.action_not_allowed");
      action = value as AllowedAction;
      continue;
    }
    props[key] = value as string;
  }
  if (type === "Button" && !action) fail("a2ui.button_needs_action");
  return { id: id as string, type: type as ComponentType, props, action, children: (raw.children as string[] | undefined) ?? [] };
}

function buildTree(components: unknown): ParsedComponent {
  if (!Array.isArray(components) || components.length === 0) fail("a2ui.components_required");
  const list = components as unknown[];
  if (list.length > LIMITS.maxComponents) fail("a2ui.too_many_components");
  const byId = new Map<string, RawComponent>();
  for (const raw of list) {
    const comp = readComponent(raw);
    if (byId.has(comp.id)) fail("a2ui.duplicate_id");
    byId.set(comp.id, comp);
  }
  if (!byId.has("root")) fail("a2ui.root_required");
  const seen = new Set<string>();
  const walk = (id: string, depth: number): ParsedComponent => {
    if (depth > LIMITS.maxDepth) fail("a2ui.too_deep");
    if (seen.has(id)) fail("a2ui.shared_or_cyclic_child");
    seen.add(id);
    const comp = byId.get(id) as RawComponent;
    const allowed = CATALOG[comp.type].children;
    const children = comp.children.map((childId) => {
      const child = byId.get(childId);
      if (!child) return fail("a2ui.unknown_child");
      if (!allowed.includes(child.type)) fail("a2ui.child_type_not_allowed");
      return walk(childId, depth + 1);
    });
    return { id: comp.id, type: comp.type, props: comp.props, action: comp.action, children };
  };
  const root = walk("root", 1);
  if (seen.size !== byId.size) fail("a2ui.orphan_component");
  return root;
}

function readValue(value: unknown): Value {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) {
    if (value.length > LIMITS.maxDiffRows) fail("a2ui.too_many_rows");
    return value.map((row) => {
      if (!isRecord(row) || Object.keys(row).sort().join() !== "after,before,field") fail("a2ui.bad_diff_row");
      const r = row as Record<string, unknown>;
      if (typeof r.field !== "string" || typeof r.before !== "string" || typeof r.after !== "string") fail("a2ui.bad_diff_row");
      return { field: r.field as string, before: r.before as string, after: r.after as string };
    });
  }
  return fail("a2ui.bad_data_value");
}

function collectBindings(node: ParsedComponent, out: Map<string, string>): void {
  for (const [prop, value] of Object.entries(node.props)) {
    if (typeof value !== "string") out.set(value.path, `${node.type}.${prop}`);
  }
  node.children.forEach((c) => collectBindings(c, out));
}

/**
 * Parse the `content` of an `ACTIVITY_SNAPSHOT` (`{"version": "1.0", "messages": [...]}`).
 *
 * Rules: one surface per snapshot; it starts with `createSurface` for this catalog (or is a
 * single `deleteSurface`); at most one `updateComponents`; every bound path has a value; a
 * DiffTable's `rows` are bound to a list of `{field, before, after}`; text props hold strings.
 */
export function parseSurfaceContent(content: unknown): ParsedSurface {
  scan(content);
  if (!isRecord(content) || content.version !== A2UI_VERSION || !Array.isArray(content.messages)) fail("a2ui.bad_content");
  const messages = (content as { messages: unknown[] }).messages;
  if (messages.length === 0 || messages.length > LIMITS.maxMessages) fail("a2ui.bad_content");
  let surfaceId: string | null = null;
  let root: ParsedComponent | null = null;
  const data: Record<string, Value> = {};
  for (const [index, message] of messages.entries()) {
    if (!isRecord(message)) return fail("a2ui.bad_envelope");
    const kinds = Object.keys(message).filter((k) => k !== "version");
    if (kinds.length !== 1 || !(ENVELOPES as readonly string[]).includes(kinds[0])) fail("a2ui.bad_envelope");
    if (message.version !== undefined && message.version !== A2UI_VERSION) fail("a2ui.bad_version");
    const kind = kinds[0];
    const body = message[kind];
    if (!isRecord(body) || typeof body.surfaceId !== "string" || !ID.test(body.surfaceId)) return fail("a2ui.bad_surface_id");
    if (surfaceId === null) surfaceId = body.surfaceId;
    if (body.surfaceId !== surfaceId) fail("a2ui.mixed_surfaces");
    if (kind === "deleteSurface") {
      if (messages.length !== 1 || Object.keys(body).length !== 1) fail("a2ui.bad_delete");
      return { surfaceId: surfaceId as string, root: null, dataModel: {}, deleted: true };
    }
    if (index === 0 && kind !== "createSurface") fail("a2ui.create_first");
    if (kind === "createSurface") {
      if (index !== 0 || body.catalogId !== CATALOG_ID || Object.keys(body).length !== 2) fail("a2ui.catalog_mismatch");
    } else if (kind === "updateComponents") {
      if (root !== null || Object.keys(body).length !== 2) fail("a2ui.bad_update_components");
      root = buildTree(body.components);
    } else {
      if (Object.keys(body).sort().join() !== "path,surfaceId,value" || typeof body.path !== "string" || !POINTER.test(body.path)) fail("a2ui.bad_data_model");
      data[body.path as string] = readValue(body.value);
    }
  }
  if (root) {
    const bound = new Map<string, string>();
    collectBindings(root, bound);
    for (const [path, where] of bound) {
      if (!(path in data)) fail("a2ui.bound_path_missing");
      const isRows = where.endsWith(".rows");
      if (isRows !== Array.isArray(data[path])) fail("a2ui.bound_value_type");
    }
  }
  return { surfaceId: surfaceId as string, root, dataModel: data, deleted: false };
}

/** True when an AG-UI event is an A2UI surface snapshot this parser handles. */
export function isA2UISnapshot(event: { type?: unknown; activityType?: unknown }): boolean {
  return event.type === "ACTIVITY_SNAPSHOT" && event.activityType === ACTIVITY_TYPE;
}
