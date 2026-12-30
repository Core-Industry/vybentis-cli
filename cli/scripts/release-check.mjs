import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { mkdir, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const cliRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function optionValue(args, option) {
  const index = args.indexOf(option);
  if (index === -1) return undefined;
  const value = args[index + 1];
  if (!value || value.startsWith("--")) {
    throw new Error(`${option} requires a value`);
  }
  return value;
}

function requireCommit(value) {
  if (!/^[0-9a-f]{40}$/u.test(value)) {
    throw new Error(
      "release source commit must be a 40 character lowercase SHA"
    );
  }
  return value;
}

async function sourceCommit() {
  const configured = process.env.SOURCE_COMMIT ?? process.env.GITHUB_SHA;
  if (configured) return requireCommit(configured);
  const { stdout } = await execute("git", ["rev-parse", "HEAD"], {
    cwd: cliRoot,
    encoding: "utf8"
  });
  return requireCommit(stdout.trim());
}

async function sourceRepository() {
  if (process.env.SOURCE_REPOSITORY) return process.env.SOURCE_REPOSITORY;
  try {
    const { stdout } = await execute("git", ["remote", "get-url", "origin"], {
      cwd: cliRoot,
      encoding: "utf8"
    });
    return stdout.trim();
  } catch {
    return "unknown";
  }
}

async function assertEmptyDirectory(path) {
  await mkdir(path, { recursive: true });
  const entries = await readdir(path);
  if (entries.length > 0) {
    throw new Error(`release output directory must be empty: ${path}`);
  }
}

async function packArtifact(outputDirectory) {
  await execute("pnpm", ["pack", "--pack-destination", outputDirectory], {
    cwd: cliRoot,
    encoding: "utf8",
    maxBuffer: 4_000_000,
    env: {
      ...process.env,
      npm_config_provenance: "false"
    }
  });
  const packageJson = JSON.parse(
    await readFile(join(cliRoot, "package.json"), "utf8")
  );
  const expectedName = `${packageJson.name.replace(/^@/u, "").replaceAll("/", "-")}-${packageJson.version}.tgz`;
  const artifacts = (await readdir(outputDirectory)).filter((name) =>
    name.endsWith(".tgz")
  );
  if (artifacts.length !== 1 || artifacts[0] !== expectedName) {
    throw new Error(
      `expected exactly one package artifact named ${expectedName}, found ${artifacts.join(", ") || "none"}`
    );
  }
  const artifact = join(outputDirectory, expectedName);
  const { stdout } = await execute("tar", ["-tzf", artifact], {
    encoding: "utf8",
    maxBuffer: 1_000_000
  });
  const entries = new Set(stdout.split("\n").filter(Boolean));
  for (const required of [
    "package/assets/opengrep-rules.yml",
    "package/dist/index.js",
    "package/LICENSE",
    "package/NOTICE",
    "package/package.json",
    "package/README.md",
    "package/THIRD_PARTY_NOTICES.txt"
  ]) {
    if (!entries.has(required)) {
      throw new Error(`package artifact is missing ${required}`);
    }
  }
  return { artifact, artifactName: expectedName, packageJson };
}

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
  process.stdout.write(
    "Usage: node cli/scripts/release-check.mjs --output <empty-directory>\n"
  );
  process.exit(0);
}

try {
  const output = optionValue(args, "--output");
  if (!output || args.length !== 2 || args[0] !== "--output") {
    throw new Error(
      "Usage: node cli/scripts/release-check.mjs --output <empty-directory>"
    );
  }
  const outputDirectory = resolve(output);
  await assertEmptyDirectory(outputDirectory);
  const { artifact, artifactName, packageJson } =
    await packArtifact(outputDirectory);
  const digest = createHash("sha256")
    .update(await readFile(artifact))
    .digest("hex");
  const manifest = {
    schema_version: 1,
    package: {
      name: packageJson.name,
      version: packageJson.version,
      node: packageJson.engines?.node ?? null
    },
    source: {
      repository: await sourceRepository(),
      commit: await sourceCommit()
    },
    artifact: {
      file: artifactName,
      sha256: digest
    }
  };
  await writeFile(
    join(outputDirectory, "vybentis-cli-release.json"),
    `${JSON.stringify(manifest, null, 2)}\n`,
    { encoding: "utf8", mode: 0o644 }
  );
  await writeFile(
    join(outputDirectory, "SHA256SUMS"),
    `${digest}  ${artifactName}\n`,
    { encoding: "utf8", mode: 0o644 }
  );
  process.stdout.write(
    `CLI release artifact verified: ${artifactName}\nSHA256: ${digest}\nManifest: ${join(outputDirectory, "vybentis-cli-release.json")}\n`
  );
} catch (error) {
  process.stderr.write(
    `${error instanceof Error ? error.message : "CLI release artifact check failed"}\n`
  );
  process.exitCode = 1;
}
