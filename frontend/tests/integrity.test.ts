import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { isA2UISnapshot, parseSurfaceContent } from "@/lib/a2ui/parser";
import { SCENARIOS } from "@/lib/scenarios";
import { CassetteError, loadCassette, loadManifest, sha256Hex, type Fetcher, type Manifest } from "@/lib/vcr-engine";

const DIR = fileURLToPath(new URL("../public/vcr-cassettes", import.meta.url));
const BASE = "/vcr-cassettes";

/** Serve files from a map of URL to bytes. */
const serve = (files: Record<string, Uint8Array | string>): Fetcher => async (url) => {
  const body = files[url];
  if (body === undefined) return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) };
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  return { ok: true, status: 200, arrayBuffer: async () => bytes.slice().buffer };
};

const disk = (file: string): Uint8Array => new Uint8Array(readFileSync(join(DIR, file)));
const manifestOnDisk = (): Manifest => JSON.parse(readFileSync(join(DIR, "manifest.json"), "utf8"));
const hex = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");

const diskFetcher: Fetcher = async (url) => {
  try {
    const bytes = disk(url.slice(BASE.length + 1));
    return { ok: true, status: 200, arrayBuffer: async () => bytes.slice().buffer };
  } catch {
    return { ok: false, status: 404, arrayBuffer: async () => new ArrayBuffer(0) };
  }
};

const codeOf = async (p: Promise<unknown>): Promise<string> => {
  try {
    await p;
  } catch (err) {
    if (err instanceof CassetteError) return err.code;
    throw err;
  }
  throw new Error("expected CassetteError");
};

describe("sha256Hex", () => {
  it("matches node:crypto", async () => {
    const bytes = new TextEncoder().encode("agentcore-shield");
    expect(await sha256Hex(bytes)).toBe(hex(bytes));
  });
});

describe("starter cassettes on disk", () => {
  const manifest = manifestOnDisk();

  it("covers all 20 OWASP scenarios", () => {
    expect(manifest.cassettes).toHaveLength(20);
    expect(manifest.cassettes.map((c) => c.id)).toEqual(SCENARIOS.map((s) => s.cassette).sort());
    const withCassette = SCENARIOS.filter((s) => s.cassette).map((s) => s.cassette);
    expect(withCassette.sort()).toEqual(manifest.cassettes.map((c) => c.id).sort());
  });

  it.each(manifest.cassettes.map((c) => c.id))("%s loads, matches its hash, and validates every AG-UI event", async (id) => {
    const cassette = await loadCassette(id, BASE, diskFetcher);
    expect(cassette.id).toBe(id);
    for (const track of ["red", "blue"] as const) {
      const types = cassette.tracks[track].frames.flatMap((f) => ("event" in f ? [f.event.type] : []));
      expect(types[0]).toBe("RUN_STARTED");
      expect(["RUN_FINISHED", "RUN_ERROR"]).toContain(types[types.length - 1]);
    }
  });

  it("blue tracks carry the required AG-UI events and parseable surfaces", async () => {
    const seen = new Set<string>();
    const rejected: string[] = [];
    for (const { id } of manifest.cassettes) {
      const cassette = await loadCassette(id, BASE, diskFetcher, manifest);
      for (const frame of cassette.tracks.blue.frames) {
        if (!("event" in frame)) continue;
        seen.add(String(frame.event.type));
        if (isA2UISnapshot(frame.event)) {
          try {
            parseSurfaceContent(frame.event.content);
          } catch {
            rejected.push(`${id}:${String(frame.event.messageId)}`);
          }
        }
      }
    }
    for (const type of ["RUN_STARTED", "SUBAGENT_STARTED", "TOOL_CALL_START", "STATE_DELTA", "ACTIVITY_SNAPSHOT", "RUN_FINISHED"]) {
      expect(seen, type).toContain(type);
    }
    // MCP03 deliberately carries one smuggled surface so the rejection shows on screen.
    expect(rejected).toEqual(["MCP03-tool-rugpull:smuggled"]);
  });

  it("no cassette emits the deprecated themeprimaryColor outside the deliberate MCP03 probe", () => {
    for (const { file } of manifest.cassettes) {
      const text = readFileSync(join(DIR, file), "utf8");
      const count = text.split("themeprimaryColor").length - 1;
      expect(count, file).toBe(file.startsWith("MCP03") ? 1 : 0);
    }
  });
});

describe("loadCassette integrity checks", () => {
  const id = "ASI01-goal-hijack";
  const file = `${id}.json`;
  const original = disk(file);
  const entry = (sha256: string, over: Partial<Manifest["cassettes"][number]> = {}): Manifest => ({
    version: 1,
    algorithm: "SHA-256",
    cassettes: [{ id, file, sha256, owaspId: "ASI01", ...over }],
  });

  it("rejects a single flipped byte", async () => {
    const tampered = original.slice();
    tampered[Math.floor(tampered.length / 2)] ^= 0x01;
    const fetcher = serve({ [`${BASE}/${file}`]: tampered });
    expect(await codeOf(loadCassette(id, BASE, fetcher, entry(hex(original))))).toBe("cassette.hash_mismatch");
  });

  it("rejects an appended byte", async () => {
    const longer = new Uint8Array([...original, 0x0a]);
    const fetcher = serve({ [`${BASE}/${file}`]: longer });
    expect(await codeOf(loadCassette(id, BASE, fetcher, entry(hex(original))))).toBe("cassette.hash_mismatch");
  });

  it("rejects a cassette that is not in the manifest", async () => {
    expect(await codeOf(loadCassette("ASI02-missing", BASE, serve({}), entry(hex(original))))).toBe("cassette.not_in_manifest");
  });

  it("rejects a file whose id differs from the manifest id", async () => {
    const other = disk("ASI06-memory-poisoning.json");
    const fetcher = serve({ [`${BASE}/${file}`]: other });
    expect(await codeOf(loadCassette(id, BASE, fetcher, entry(hex(other))))).toBe("cassette.id_mismatch");
  });

  it("rejects bytes that hash correctly but are not JSON", async () => {
    const junk = new Uint8Array([0xff, 0xfe, 0x00]);
    const fetcher = serve({ [`${BASE}/${file}`]: junk });
    expect(await codeOf(loadCassette(id, BASE, fetcher, entry(hex(junk))))).toBe("cassette.not_json");
  });

  it("rejects valid JSON that breaks the AG-UI event schema", async () => {
    const raw = JSON.parse(new TextDecoder().decode(original));
    raw.tracks.blue.frames[0].event = { type: "NOT_AN_AGUI_EVENT" };
    const bytes = new TextEncoder().encode(JSON.stringify(raw));
    const fetcher = serve({ [`${BASE}/${file}`]: bytes });
    expect(await codeOf(loadCassette(id, BASE, fetcher, entry(hex(bytes))))).toBe("cassette.bad_event");
  });

  it("rejects frames out of time order", async () => {
    const raw = JSON.parse(new TextDecoder().decode(original));
    raw.tracks.red.frames[0].at = 999_999;
    const bytes = new TextEncoder().encode(JSON.stringify(raw));
    const fetcher = serve({ [`${BASE}/${file}`]: bytes });
    expect(await codeOf(loadCassette(id, BASE, fetcher, entry(hex(bytes))))).toBe("cassette.out_of_order");
  });

  it("rejects events after the run ended", async () => {
    const raw = JSON.parse(new TextDecoder().decode(original));
    const frames = raw.tracks.red.frames;
    frames.push({ at: frames[frames.length - 1].at + 100, event: { type: "STATE_DELTA", delta: [] } });
    const bytes = new TextEncoder().encode(JSON.stringify(raw));
    const fetcher = serve({ [`${BASE}/${file}`]: bytes });
    expect(await codeOf(loadCassette(id, BASE, fetcher, entry(hex(bytes))))).toBe("cassette.bad_lifecycle");
  });

  it("reports a failed fetch", async () => {
    expect(await codeOf(loadCassette(id, BASE, serve({}), entry(hex(original))))).toBe("cassette.fetch_failed");
  });

  it("rejects a malformed manifest", async () => {
    const fetcher = serve({ [`${BASE}/manifest.json`]: JSON.stringify({ version: 1, algorithm: "MD5", cassettes: [] }) });
    expect(await codeOf(loadManifest(BASE, fetcher))).toBe("cassette.bad_manifest");
  });

  it("rejects manifest file names with path segments", async () => {
    const fetcher = serve({ [`${BASE}/manifest.json`]: JSON.stringify(entry(hex(original), { file: "../secrets.json" })) });
    expect(await codeOf(loadManifest(BASE, fetcher))).toBe("cassette.bad_manifest");
  });
});
