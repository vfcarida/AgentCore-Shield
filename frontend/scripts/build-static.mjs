#!/usr/bin/env node
/**
 * Static export for GitHub Pages (Offline VCR Replay only).
 *
 * Runs `next build` with SHIELD_STATIC_EXPORT=1, which drops every route handler, then adds
 * `.nojekyll` (GitHub Pages would otherwise hide the `_next/` folder) and verifies the output.
 *
 *   NEXT_PUBLIC_BASE_PATH=/agentcore-shield node scripts/build-static.mjs
 */

import { spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const env = { ...process.env, SHIELD_STATIC_EXPORT: "1", NEXT_TELEMETRY_DISABLED: "1" };
const next = join(root, "node_modules", "next", "dist", "bin", "next");
const build = spawnSync(process.execPath, [next, "build"], { cwd: root, env, stdio: "inherit" });
if (build.status !== 0) process.exit(build.status ?? 1);
writeFileSync(join(root, "out", ".nojekyll"), "");
const verify = spawnSync(process.execPath, [join(root, "scripts", "verify-static-export.mjs")], { cwd: root, env, stdio: "inherit" });
process.exit(verify.status ?? 1);
