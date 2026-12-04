/**
 * Load cassettes only when their bytes match the SHA-256 in the manifest.
 *
 * The manifest (`vcr-cassettes/manifest.json`) is built by `scripts/build-cassette-manifest.mjs`
 * and served from the same origin. A cassette that was edited, truncated, or swapped fails the
 * check and is never parsed. The manifest itself is not signed; it guards against corrupted or
 * mismatched files, not against someone who can rewrite the whole site.
 */

import { CassetteError, manifestSchema, validateCassette, type Cassette, type Manifest } from "./schema";

export type Fetcher = (url: string) => Promise<{ ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> }>;

export async function sha256Hex(bytes: ArrayBuffer | Uint8Array): Promise<string> {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", data as BufferSource);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function fetchBytes(fetcher: Fetcher, url: string): Promise<ArrayBuffer> {
  const response = await fetcher(url);
  if (!response.ok) throw new CassetteError("cassette.fetch_failed", String(response.status));
  return response.arrayBuffer();
}

export async function loadManifest(baseUrl: string, fetcher: Fetcher = fetch): Promise<Manifest> {
  const bytes = await fetchBytes(fetcher, `${baseUrl}/manifest.json`);
  const parsed = manifestSchema.safeParse(JSON.parse(new TextDecoder().decode(bytes)));
  if (!parsed.success) throw new CassetteError("cassette.bad_manifest");
  return parsed.data;
}

/** Fetch, verify, parse, and validate one cassette. Throws `CassetteError` on any problem. */
export async function loadCassette(id: string, baseUrl: string, fetcher: Fetcher = fetch, manifest?: Manifest): Promise<Cassette> {
  const index = manifest ?? (await loadManifest(baseUrl, fetcher));
  const entry = index.cassettes.find((c) => c.id === id);
  if (!entry) throw new CassetteError("cassette.not_in_manifest", id);
  const bytes = await fetchBytes(fetcher, `${baseUrl}/${entry.file}`);
  const actual = await sha256Hex(bytes);
  if (!timingSafeEqual(actual, entry.sha256)) throw new CassetteError("cassette.hash_mismatch", id);
  let raw: unknown;
  try {
    raw = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw new CassetteError("cassette.not_json", id);
  }
  const cassette = validateCassette(raw);
  if (cassette.id !== id) throw new CassetteError("cassette.id_mismatch", id);
  return cassette;
}
