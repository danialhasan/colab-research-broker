import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: ["test/**/*.test.ts"],
    reporters: [["default", { summary: false }]],
    testTimeout: 30000,
    hookTimeout: 15000,
  },
});
