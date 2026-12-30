import {
  link,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  stat,
  symlink,
  writeFile
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { writePrivateOutput } from "../src/private-output.js";

let temporary = "";

afterEach(async () => {
  if (temporary) await rm(temporary, { recursive: true, force: true });
  temporary = "";
});

async function createTemporaryDirectory(): Promise<string> {
  temporary = await mkdtemp(`${tmpdir()}/vybentis-private-output-`);
  return temporary;
}

describe("private CLI report output", () => {
  it("creates a private report atomically in a regular output directory", async () => {
    const directory = await createTemporaryDirectory();
    const report = resolve(directory, "report.json");

    await expect(writePrivateOutput(report, '{"ok":true}\n')).resolves.toBe(
      report
    );
    expect(await readFile(report, "utf8")).toBe('{"ok":true}\n');
    expect((await stat(report)).mode & 0o777).toBe(0o600);
    expect(
      (await readdir(directory)).filter((entry) =>
        entry.startsWith(".vybentis-output-")
      )
    ).toEqual([]);
  });

  it("replaces an existing world-readable report with a private inode", async () => {
    const directory = await createTemporaryDirectory();
    const report = resolve(directory, "report.json");
    await writeFile(report, "old", { mode: 0o644 });
    const before = await lstat(report);

    await writePrivateOutput(report, "new");

    const after = await lstat(report);
    expect(await readFile(report, "utf8")).toBe("new");
    expect(after.ino).not.toBe(before.ino);
    expect(after.mode & 0o777).toBe(0o600);
  });

  it("rejects a final symbolic link without touching its target", async () => {
    const directory = await createTemporaryDirectory();
    const sentinel = resolve(directory, "sentinel.txt");
    const report = resolve(directory, "report.json");
    await writeFile(sentinel, "keep", { mode: 0o644 });
    await symlink(sentinel, report);

    await expect(writePrivateOutput(report, "report")).rejects.toThrow(
      "vybentis_output_symlink"
    );
    expect(await readFile(sentinel, "utf8")).toBe("keep");
    expect((await stat(sentinel)).mode & 0o777).toBe(0o644);
  });

  it("rejects symbolic link parent components", async () => {
    const directory = await createTemporaryDirectory();
    const external = resolve(directory, "external");
    const artifactDirectory = resolve(directory, "artifacts");
    await mkdir(external);
    await symlink(external, artifactDirectory);
    const sentinel = join(external, "report.json");
    await writeFile(sentinel, "keep", { mode: 0o644 });

    await expect(
      writePrivateOutput(join(artifactDirectory, "report.json"), "report")
    ).rejects.toThrow("vybentis_output_parent_symlink");
    expect(await readFile(sentinel, "utf8")).toBe("keep");
    expect((await stat(sentinel)).mode & 0o777).toBe(0o644);
  });

  it("replaces a hardlinked destination rather than mutating the shared inode", async () => {
    const directory = await createTemporaryDirectory();
    const sentinel = resolve(directory, "sentinel.txt");
    const report = resolve(directory, "report.json");
    await writeFile(sentinel, "keep", { mode: 0o644 });
    await link(sentinel, report);

    await writePrivateOutput(report, "report");

    expect(await readFile(sentinel, "utf8")).toBe("keep");
    expect((await lstat(sentinel)).nlink).toBe(1);
    expect((await lstat(report)).nlink).toBe(1);
    expect((await stat(report)).mode & 0o777).toBe(0o600);
  });
});
