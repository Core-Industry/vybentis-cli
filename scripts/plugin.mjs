import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";

import { bundleCli, repositoryRoot } from "./bundle.mjs";

const check = process.argv.includes("--check");
const read = (path) => readFile(join(repositoryRoot, path), "utf8");
const { code, notices } = await bundleCli();

const generated = new Map([
  ["plugin/scripts/vybentis.mjs", code],
  [
    "plugin/assets/opengrep-rules.yml",
    await read("cli/assets/opengrep-rules.yml")
  ],
  ["plugin/LICENSE", await read("LICENSE")],
  ["plugin/NOTICE", await read("NOTICE")],
  ["plugin/THIRD_PARTY_NOTICES.txt", notices],
  ["THIRD_PARTY_NOTICES.txt", notices]
]);

const problems = [];
for (const [path, content] of generated) {
  if (!check) {
    await mkdir(dirname(join(repositoryRoot, path)), { recursive: true });
    await writeFile(join(repositoryRoot, path), content);
    continue;
  }
  const committed = await read(path).catch(() => null);
  if (committed !== content) problems.push(`${path} is stale`);
}

const { version } = JSON.parse(await read("cli/package.json"));
for (const path of [
  "plugin/.claude-plugin/plugin.json",
  "plugin/.codex-plugin/plugin.json"
]) {
  if (JSON.parse(await read(path)).version !== version) {
    problems.push(`${path} does not have the CLI version ${version}`);
  }
}

if (problems.length > 0) {
  process.stderr.write(
    `${problems.join("\n")}\nRun "pnpm plugin:build" and commit the result.\n`
  );
  process.exitCode = 1;
} else {
  process.stdout.write(
    check ? "Plugin files are up to date\n" : "Plugin files written\n"
  );
}
