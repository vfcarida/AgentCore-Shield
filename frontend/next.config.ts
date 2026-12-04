import type { NextConfig } from "next";

/**
 * Two builds from one source tree:
 *
 * - Server build (`next build`): Live AWS AgentCore mode with the BFF route handlers.
 * - Static build (`SHIELD_STATIC_EXPORT=1`, run by `scripts/build-static.mjs`): Offline VCR
 *   Replay only, for GitHub Pages. `pageExtensions: ["tsx"]` drops every `route.ts`, so no API
 *   route (and no Cognito or AgentCore code path) exists in the export.
 */
const staticExport = process.env.SHIELD_STATIC_EXPORT === "1";
const basePath = process.env.NEXT_PUBLIC_BASE_PATH || undefined;

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "Content-Security-Policy", value: "frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self' https://*.amazoncognito.com" },
];

const config: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  basePath,
  env: { NEXT_PUBLIC_SHIELD_LIVE: staticExport ? "0" : (process.env.NEXT_PUBLIC_SHIELD_LIVE ?? "1") },
  ...(staticExport
    ? { output: "export", pageExtensions: ["tsx"], trailingSlash: true, images: { unoptimized: true } }
    : {
        pageExtensions: ["tsx", "ts"],
        async headers() {
          return [{ source: "/:path*", headers: securityHeaders }];
        },
      }),
};

export default config;
