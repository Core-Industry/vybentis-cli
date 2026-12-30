import { execFile } from "node:child_process";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { promisify } from "node:util";

import { describe, expect, it } from "vitest";

const execute = promisify(execFile);
const repositoryRoot = resolve(import.meta.dirname, "../..");
const sourceCommit = "0123456789abcdef0123456789abcdef01234567";

describe("CLI release path", () => {
  it("creates a hash-bound installable artifact and manifest", async () => {
    const output = await mkdtemp(
      resolve(tmpdir(), "vybentis-cli-release-test-")
    );
    try {
      const { stdout } = await execute(
        process.execPath,
        [
          resolve(repositoryRoot, "cli/scripts/release-check.mjs"),
          "--output",
          output
        ],
        {
          cwd: repositoryRoot,
          encoding: "utf8",
          maxBuffer: 4_000_000,
          env: { ...process.env, SOURCE_COMMIT: sourceCommit }
        }
      );
      const manifest = JSON.parse(
        await readFile(resolve(output, "vybentis-cli-release.json"), "utf8")
      ) as {
        schema_version: number;
        package: { name: string; version: string; node: string };
        source: { commit: string };
        artifact: { file: string; sha256: string };
      };
      expect(stdout).toContain("CLI release artifact verified:");
      expect(manifest).toMatchObject({
        schema_version: 1,
        package: {
          name: "@vybentis/cli",
          version: "0.1.0",
          node: ">=22.0.0 <25"
        },
        source: { commit: sourceCommit }
      });
      expect(manifest.artifact.file).toBe("vybentis-cli-0.1.0.tgz");
      expect(manifest.artifact.sha256).toMatch(/^[0-9a-f]{64}$/u);
      expect(await readFile(resolve(output, "SHA256SUMS"), "utf8")).toBe(
        `${manifest.artifact.sha256}  ${manifest.artifact.file}\n`
      );
      expect(await readdir(output)).toEqual(
        expect.arrayContaining([
          "SHA256SUMS",
          "vybentis-cli-0.1.0.tgz",
          "vybentis-cli-release.json"
        ])
      );
    } finally {
      await rm(output, { force: true, recursive: true });
    }
  }, 60_000);
});
