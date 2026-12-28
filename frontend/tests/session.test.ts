import * as fc from "fast-check";
import { describe, expect, it } from "vitest";

import { deriveSessionId, isValidSessionId, MIN_SESSION_LENGTH, SESSION_PREFIX } from "@/lib/agentcore/session";

describe("deriveSessionId", () => {
  it("returns shield-sess-<uuid v8>, 48 characters", () => {
    const id = deriveSessionId("user-sub-1", "thread-1", "blue");
    expect(id.startsWith(SESSION_PREFIX)).toBe(true);
    expect(id).toHaveLength(48);
    expect(id).toMatch(/^shield-sess-[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(isValidSessionId(id)).toBe(true);
  });

  it("is deterministic per subject, thread, and mode, so retries reuse the session", () => {
    fc.assert(
      fc.property(fc.string({ minLength: 1 }), fc.string({ minLength: 1 }), (sub, thread) => {
        const a = deriveSessionId(sub, thread, "blue");
        expect(deriveSessionId(sub, thread, "blue")).toBe(a);
        expect(deriveSessionId(sub, thread, "red")).not.toBe(a);
        expect(isValidSessionId(a)).toBe(true);
      }),
      { numRuns: 1000 },
    );
  });

  it("separates subjects even when concatenation would collide", () => {
    expect(deriveSessionId("ab", "c", "blue")).not.toBe(deriveSessionId("a", "bc", "blue"));
  });

  it("requires a subject and a thread", () => {
    expect(() => deriveSessionId("", "t", "blue")).toThrow();
    expect(() => deriveSessionId("s", "", "blue")).toThrow();
  });
});

describe("isValidSessionId", () => {
  it("enforces the 33-character Runtime minimum at the boundary", () => {
    expect(MIN_SESSION_LENGTH).toBe(33);
    expect(isValidSessionId("x".repeat(32))).toBe(false);
    expect(isValidSessionId(`${SESSION_PREFIX}${"a".repeat(21)}`)).toBe(false); // 33 chars, wrong shape
  });

  it("rejects anything that is not the derived shape", () => {
    for (const bad of ["", "shield-sess-", "shield-sess-00000000-0000-0000-0000-00000000000", "SHIELD-SESS-00000000-0000-0000-0000-000000000000", "shield-sess-00000000-0000-0000-0000-000000000000\n"]) {
      expect(isValidSessionId(bad), JSON.stringify(bad)).toBe(false);
    }
    expect(isValidSessionId("shield-sess-00000000-0000-0000-0000-000000000000")).toBe(true);
  });
});
