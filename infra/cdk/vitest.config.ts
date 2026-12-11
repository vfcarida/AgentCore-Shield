import { defineConfig } from "vitest/config";

// Template tests synthesize whole stacks. With the Lambdas, the approval workflow and the SLO dashboard that takes
// a few seconds each, and more on a busy CI runner, so the default 5 seconds is too tight.
export default defineConfig({
  test: { testTimeout: 60_000, hookTimeout: 60_000 },
});