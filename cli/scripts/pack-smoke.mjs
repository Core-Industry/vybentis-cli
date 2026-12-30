import { execFile } from "node:child_process";
import { cp, mkdtemp, mkdir, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const cliRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryRoot = resolve(cliRoot, "..");
const secureFixture = resolve(
  repositoryRoot,
  "fixtures/secure/repository-security"
);

async function run(command, args, options) {
  try {
    return await execute(command, args, {
      encoding: "utf8",
      maxBuffer: 4_000_000,
      ...options
    });
  } catch (error) {
    const stdout = typeof error?.stdout === "string" ? error.stdout : "";
    const stderr = typeof error?.stderr === "string" ? error.stderr : "";
    throw new Error(
      `${command} ${args.join(" ")} failed\n${stdout}${stderr}`.trim(),
      { cause: error }
    );
  }
}

const temporaryRoot = await mkdtemp(join(tmpdir(), "vybentis-cli-pack-smoke-"));

try {
  const packDirectory = join(temporaryRoot, "pack");
  const installDirectory = join(temporaryRoot, "install");
  const npmCache = join(temporaryRoot, "npm-cache");
  const scanRoot = join(temporaryRoot, "secure-fixture");
  const artifact = join(temporaryRoot, "vybentis.sarif");
  await mkdir(packDirectory);
  await mkdir(installDirectory);
  await mkdir(npmCache);
  await cp(secureFixture, scanRoot, { recursive: true });

  await run("pnpm", ["pack", "--pack-destination", packDirectory], {
    cwd: cliRoot
  });
  const tarballs = (await readdir(packDirectory)).filter((name) =>
    name.endsWith(".tgz")
  );
  if (tarballs.length !== 1) {
    throw new Error(`Expected one CLI tarball, found ${tarballs.length}`);
  }

  const tarball = join(packDirectory, tarballs[0]);
  await run(
    "npm",
    [
      "install",
      "--prefix",
      installDirectory,
      "--ignore-scripts",
      "--no-audit",
      "--no-fund",
      tarball
    ],
    {
      cwd: installDirectory,
      env: {
        ...process.env,
        npm_config_cache: npmCache,
        npm_config_update_notifier: "false"
      }
    }
  );

  const executable = join(installDirectory, "node_modules/.bin/vybentis");
  await run("node", [executable, "init", scanRoot], {
    cwd: repositoryRoot
  });
  await run(
    "node",
    [
      executable,
      "scan",
      scanRoot,
      "--local",
      "--allow-partial",
      "--format",
      "sarif",
      "--output",
      artifact
    ],
    { cwd: repositoryRoot }
  );

  const report = JSON.parse(await readFile(artifact, "utf8"));
  if (report.version !== "2.1.0" || !Array.isArray(report.runs)) {
    throw new Error("Installed CLI did not produce a SARIF 2.1 report");
  }

  process.stdout.write(
    `CLI pack smoke passed: ${tarballs[0]} installed and produced SARIF\n`
  );
} finally {
  await rm(temporaryRoot, { recursive: true, force: true });
}
