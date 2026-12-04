#!/usr/bin/env node
/**
 * Build public/vcr-cassettes/manifest.json: the SHA-256 of every cassette's exact bytes.
 * The VCR engine refuses any cassette whose bytes do not match.
 *
 *   node scripts/build-cassette-manifest.mjs
 */

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "public", "vcr-cassettes");

export function buildManifest(dir = DEFAULT_DIR) {
  const cassettes = readdirSync(dir)
    .filter((f) => f.endsWith(".json") && f !== "manifest.json")
    .sort()
    .map((file) => {
      const bytes = readFileSync(join(dir, file));
      const parsed = JSON.parse(bytes.toString("utf8"));
      return { id: parsed.id, file, sha256: createHash("sha256").update(bytes).digest("hex"), owaspId: parsed.owaspId };
    });
  const manifest = { version: 1, algorithm: "SHA-256", cassettes };
  writeFileSync(join(dir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  return manifest;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const manifest = buildManifest();
  console.log(`manifest: ${manifest.cassettes.length} cassettes`);
}
