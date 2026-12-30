import {
  chmod,
  mkdir,
  mkdtemp,
  realpath,
  rm,
  symlink,
  writeFile
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  probeRepositoryTool,
  processToolRunner,
  repositoryTools,
  resolveToolPath,
  runGitleaks,
  trustedPathDirectories
} from "../src/index.js";

let base = "";
let project = "";
let installed = "";

async function program(path: string, output = "8.30.0"): Promise<string> {
  await writeFile(path, `#!/bin/sh\necho ${output}\n`);
  await chmod(path, 0o755);
  return path;
}

beforeEach(async () => {
  base = await realpath(await mkdtemp(join(tmpdir(), "vybentis-tool-path-")));
  project = join(base, "project");
  installed = join(base, "installed");
  await mkdir(join(project, "bin"), { recursive: true });
  await mkdir(installed);
});

afterEach(async () => {
  await rm(base, { recursive: true, force: true });
});

describe.skipIf(process.platform === "win32")("scanner lookup", () => {
  const find = (...entries: string[]) =>
    resolveToolPath("gitleaks", project, { PATH: entries.join(":") });

  it("finds a normal and a Homebrew style install", async () => {
    const cellar = join(base, "Cellar/gitleaks/8.30.0/bin");
    await mkdir(cellar, { recursive: true });
    await program(join(cellar, "gitleaks"));
    expect(await find(cellar)).toBe(join(cellar, "gitleaks"));

    await symlink(join(cellar, "gitleaks"), join(installed, "gitleaks"));
    expect(await find(installed)).toBe(join(installed, "gitleaks"));
  });

  it("never uses a program from the scanned project", async () => {
    await program(join(project, "gitleaks"));
    await program(join(project, "bin/gitleaks"));
    await symlink(join(project, "bin"), join(base, "linked-directory"));
    await symlink(join(project, "gitleaks"), join(installed, "gitleaks"));
    await symlink(project, join(base, "alias"));

    for (const entry of [
      ".",
      "",
      "bin",
      "./bin",
      project,
      join(project, "bin"),
      join(installed, "../project/bin"),
      join(base, "linked-directory"),
      join(base, "alias/bin"),
      installed
    ]) {
      expect(await find(entry), entry).toBeNull();
    }
  });

  it("ignores a project directory that links to a place outside", async () => {
    await program(join(installed, "gitleaks"));
    await symlink(installed, join(project, "tools"));
    await symlink(project, join(base, "alias"));
    expect(await find(join(project, "tools"))).toBeNull();
    expect(await find(join(base, "alias/tools"))).toBeNull();
  });

  it("does not trust the rest of the Git project around a subfolder", async () => {
    const outer = join(project, "bin");
    await program(join(outer, "gitleaks"));
    const module = join(project, "packages/module");
    const sub = join(module, "src");
    await mkdir(sub, { recursive: true });
    const findFrom = (home?: string) =>
      resolveToolPath("gitleaks", sub, { PATH: outer }, process.platform, home);
    expect(await findFrom()).toBe(join(outer, "gitleaks"));

    await mkdir(join(project, ".git"));
    expect(await findFrom()).toBeNull();
    // A submodule has a `.git` file of its own.
    await writeFile(join(module, ".git"), "gitdir: ../../.git/modules/module");
    expect(await findFrom()).toBeNull();
    // A home folder kept in Git does not hide the programs of the user.
    expect(await findFrom(project)).toBe(join(outer, "gitleaks"));
  });

  it("continues with the next usable entry", async () => {
    await program(join(project, "bin/gitleaks"));
    const plain = join(base, "plain");
    await mkdir(plain);
    await writeFile(join(plain, "gitleaks"), "not executable");
    const directory = join(base, "directory");
    await mkdir(join(directory, "gitleaks"), { recursive: true });
    const expected = await program(join(installed, "gitleaks"));
    expect(
      await find(
        "",
        ".",
        join(project, "bin"),
        join(base, "missing"),
        plain,
        directory,
        installed
      )
    ).toBe(expected);
  });

  it("accepts a neighbor whose name starts like the project", async () => {
    const neighbor = join(base, "project-tools");
    await mkdir(neighbor);
    const expected = await program(join(neighbor, "gitleaks"));
    expect(await find(neighbor)).toBe(expected);
  });

  it("uses only directly startable PATHEXT types on Windows", async () => {
    const windows = (PATHEXT?: string) =>
      resolveToolPath(
        "gitleaks",
        project,
        {
          PATH: [".", "", project, installed].join(";"),
          ...(PATHEXT ? { PATHEXT } : {})
        },
        "win32"
      );
    await writeFile(join(project, "gitleaks.exe"), "");
    await writeFile(join(installed, "gitleaks"), "");
    await writeFile(join(installed, "gitleaks.cmd"), "");
    expect(await windows(".cmd;.exe")).toBeNull();

    await writeFile(join(installed, "gitleaks.exe"), "");
    expect(await windows(".cmd;.exe")).toBe(join(installed, "gitleaks.exe"));
    expect(await windows(".cmd")).toBeNull();
  });

  it("gives tools only the trusted PATH directories", async () => {
    expect(
      await trustedPathDirectories(project, {
        PATH: ["", ".", "bin", project, installed].join(":")
      })
    ).toEqual([installed]);
    expect(await trustedPathDirectories(project, {})).toEqual([]);
  });

  it("does not start a project program in a scan or a version check", async () => {
    const marker = join(base, "started");
    await writeFile(
      join(project, "gitleaks"),
      `#!/bin/sh\ntouch "${marker}"\necho 8.30.0\n`
    );
    await chmod(join(project, "gitleaks"), 0o755);
    const path = process.env.PATH;
    process.env.PATH = `:.:${project}`;
    try {
      expect(
        await probeRepositoryTool(
          repositoryTools.gitleaks,
          processToolRunner,
          project
        )
      ).toEqual({ state: "missing" });
      expect(
        await runGitleaks(project, "2026-08-23T20:00:00.000Z", "en")
      ).toMatchObject({
        engine: { version: "0.0.0" },
        coverageReason: "Gitleaks is not installed."
      });
      await expect(
        processToolRunner.run("gitleaks", ["version"], {
          cwd: project,
          timeoutMs: 1_000,
          maxOutputBytes: 1_000
        })
      ).rejects.toThrow("repository_tool_path_not_absolute");
    } finally {
      process.env.PATH = path;
    }
    await expect(realpath(marker)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("uses the same resolved program for the version check and the scan", async () => {
    const started: string[] = [];
    await runGitleaks(project, "2026-08-23T20:00:00.000Z", "en", {
      async resolve() {
        started.push("resolve");
        return "/opt/tools/gitleaks";
      },
      async run(command, args) {
        started.push(`${command} ${args[0]}`);
        return { exitCode: 0, stdout: "8.30.0", stderr: "" };
      }
    });
    expect(started).toEqual([
      "resolve",
      "/opt/tools/gitleaks version",
      "/opt/tools/gitleaks dir"
    ]);
  });
});
