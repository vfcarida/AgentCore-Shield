#!/usr/bin/env node
/**
 * Check a static export in out/ is safe and complete for GitHub Pages:
 *
 * 1. index.html and .nojekyll exist.
 * 2. No API route was exported (no out/api, no "api/copilotkit" or "api/auth" HTML).
 * 3. Every cassette in the manifest is present and its bytes match the SHA-256.
 * 4. No server-only code or configuration leaked into the bundle: the Runtime session header,
 *    the Cognito token cookie name, server environment variable names, or AWS key shapes.
 */

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const out = join(dirname(fileURLToPath(import.meta.url)), "..", "out");
const problems = [];
const must = (cond, message) => cond || problems.push(message);

must(existsSync(join(out, "index.html")), "out/index.html is missing");
must(existsSync(join(out, ".nojekyll")), "out/.nojekyll is missing");
must(!existsSync(join(out, "api")), "out/api exists: a route handler was exported");

const cassetteDir = join(out, "vcr-cassettes");
const manifestPath = join(cassetteDir, "manifest.json");
if (existsSync(manifestPath)) {
  const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
  must(manifest.cassettes.length >= 3, "fewer than 3 cassettes in the manifest");
  for (const entry of manifest.cassettes) {
    const file = join(cassetteDir, entry.file);
    if (!existsSync(file)) {
      problems.push(`cassette missing: ${entry.file}`);
      continue;
    }
    const hash = createHash("sha256").update(readFileSync(file)).digest("hex");
    must(hash === entry.sha256, `hash mismatch: ${entry.file}`);
  }
} else {
  problems.push("vcr-cassettes/manifest.json is missing");
}

const FORBIDDEN = [
  ["X-Amzn-Bedrock-AgentCore-Runtime-Session-Id", "Runtime session header (server-only code in the bundle)"],
  ["shield_tokens", "token cookie name"],
  ["COGNITO_CLIENT_ID", "server environment variable name"],
  ["SHIELD_BLUE_RUNTIME_ARN", "server environment variable name"],
  ["HITL_API_URL", "server environment variable name"],
  ["/api/copilotkit", "Live mode client code (the VCR-only export must not ship it)"],
  ["/api/auth/", "Live mode sign-in code (the VCR-only export must not ship it)"],
  [/AKIA[0-9A-Z]{16}/, "AWS access key shape"],
  [/aws_secret_access_key/i, "AWS secret key name"],
];

function walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const name = entry.name;
    const path = join(dir, name);
    if (entry.isDirectory()) {
      walk(path);
      continue;
    }
    if (!/\.(js|html|txt|json|css)$/.test(name) || path.startsWith(cassetteDir)) continue;
    const text = readFileSync(path, "utf8");
    for (const [needle, label] of FORBIDDEN) {
      const hit = typeof needle === "string" ? text.includes(needle) : needle.test(text);
      if (hit) problems.push(`${relative(out, path)}: ${label}`);
    }
  }
}
if (existsSync(out)) walk(out);

if (problems.length) {
  console.error(`static export check FAILED:\n- ${problems.join("\n- ")}`);
  process.exit(1);
}
console.log("static export check passed");
