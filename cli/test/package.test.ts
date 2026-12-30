import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { describe, expect, it } from "vitest";

const execute = promisify(execFile);

describe("CLI package", () => {
  it("publishes the executable, the Opengrep rules and every license text", async () => {
    const { stdout } = await execute("pnpm", ["pack", "--dry-run", "--json"], {
      cwd: new URL("..", import.meta.url),
      encoding: "utf8",
      maxBuffer: 2_000_000
    });
    const jsonStart = stdout.lastIndexOf("\n{");
    const packed = JSON.parse(
      stdout.slice(jsonStart === -1 ? 0 : jsonStart + 1)
    ) as { files: Array<{ path: string }> };
    expect(packed.files.map(({ path }) => path)).toEqual(
      expect.arrayContaining([
        "assets/opengrep-rules.yml",
        "dist/index.js",
        "LICENSE",
        "NOTICE",
        "package.json",
        "README.md",
        "THIRD_PARTY_NOTICES.txt"
      ])
    );
    expect(packed.files.some(({ path }) => path.endsWith(".map"))).toBe(false);
  }, 30_000);
});
