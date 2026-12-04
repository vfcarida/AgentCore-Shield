/**
 * Runtime session IDs for AgentCore: `shield-sess-<uuid>`, 48 characters (the Runtime needs 33 or more).
 *
 * The UUID is derived from the authenticated subject, the AG-UI thread, and the pane (red or
 * blue), so a retry of the same conversation maps to the same Runtime session and two users
 * never share one. Server-only: it is computed in the BFF for every run.
 */

import "server-only";

import { createHash } from "node:crypto";

export const SESSION_PREFIX = "shield-sess-";
export const MIN_SESSION_LENGTH = 33;
const SESSION_PATTERN = /^shield-sess-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export type PaneMode = "red" | "blue";

/** Format 16 bytes as an RFC 9562 version 8 (custom) UUID. */
function uuidV8(bytes: Uint8Array): string {
  const b = bytes.slice(0, 16);
  b[6] = (b[6] & 0x0f) | 0x80;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = Buffer.from(b).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/** Length-prefixed fields keep ("ab","c") and ("a","bc") apart. */
export function deriveSessionId(subject: string, threadId: string, mode: PaneMode): string {
  if (!subject || !threadId) throw new Error("subject and thread are required");
  const digest = createHash("sha256").update(`agentcore-shield|${mode}|${subject.length}:${subject}|${threadId.length}:${threadId}`, "utf8").digest();
  return SESSION_PREFIX + uuidV8(digest);
}

export function isValidSessionId(value: string): boolean {
  return value.length >= MIN_SESSION_LENGTH && SESSION_PATTERN.test(value);
}
