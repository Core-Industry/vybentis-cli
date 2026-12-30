import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["cli/test/**/*.test.ts", "packages/*/test/**/*.test.ts"],
    // Several CLI tests build and pack the same package directory.
    fileParallelism: false
  }
});
