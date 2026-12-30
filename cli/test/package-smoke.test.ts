import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { describe, expect, it } from "vitest";

const execute = promisify(execFile);

describe("CLI package smoke", () => {
  it("packs, installs and runs the bundled CLI against a secure fixture", async () => {
    const script = fileURLToPath(
      new URL("../scripts/pack-smoke.mjs", import.meta.url)
    );
    const { stdout } = await execute(process.execPath, [script], {
      cwd: fileURLToPath(new URL("../..", import.meta.url)),
      encoding: "utf8",
      maxBuffer: 4_000_000
    });

    expect(stdout).toContain("CLI pack smoke passed:");
    expect(stdout).toContain("produced SARIF");
  }, 120_000);
});
