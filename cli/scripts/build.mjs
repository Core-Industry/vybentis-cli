import { chmod, copyFile, mkdir, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { bundleCli, repositoryRoot } from "../../scripts/bundle.mjs";

const cliRoot = join(repositoryRoot, "cli");
const { code, notices } = await bundleCli();

await rm(join(cliRoot, "dist"), { recursive: true, force: true });
await mkdir(join(cliRoot, "dist"));
await writeFile(join(cliRoot, "dist/index.js"), code);
await chmod(join(cliRoot, "dist/index.js"), 0o755);
await writeFile(join(cliRoot, "THIRD_PARTY_NOTICES.txt"), notices);
for (const name of ["LICENSE", "NOTICE"]) {
  await copyFile(join(repositoryRoot, name), join(cliRoot, name));
}
