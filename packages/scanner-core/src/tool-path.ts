import { constants } from "node:fs";
import { access, lstat, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, sep } from "node:path";

type ToolPathEnvironment = Readonly<{ PATH?: string; PATHEXT?: string }>;

function isInside(root: string, path: string): boolean {
  const difference = relative(root, path);
  return (
    difference !== ".." &&
    !difference.startsWith(`..${sep}`) &&
    !isAbsolute(difference)
  );
}

/** True when the path or one of its parent directories leads into the root. */
async function leadsInto(root: string, path: string): Promise<boolean> {
  for (let current = path; ; current = dirname(current)) {
    if (isInside(root, await realpath(current))) return true;
    if (current === dirname(current)) return false;
  }
}

/**
 * Widens a scanned folder to the Git work tree around it, so that a scan of a
 * subfolder does not trust programs from the rest of the project. The outermost
 * work tree counts because submodules have their own `.git`. The home folder
 * and its parents never count: many people keep settings there in Git.
 */
async function untrustedRoot(root: string, home: string): Promise<string> {
  const scanned = await realpath(root);
  const homeRoot = await realpath(home).catch(() => home);
  let widest = scanned;
  for (let current = scanned; ; current = dirname(current)) {
    if (isInside(current, homeRoot)) return widest;
    if (
      await lstat(join(current, ".git")).then(
        () => true,
        () => false
      )
    ) {
      widest = current;
    }
    if (current === dirname(current)) return widest;
  }
}

/**
 * Returns the PATH directories that the scanned project cannot control. Empty
 * and relative entries depend on the working directory and are dropped.
 */
export async function trustedPathDirectories(
  root: string,
  environment: ToolPathEnvironment,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir()
): Promise<string[]> {
  const projectRoot = await untrustedRoot(root, home);
  const directories: string[] = [];
  for (const entry of (environment.PATH ?? "").split(
    platform === "win32" ? ";" : ":"
  )) {
    if (!isAbsolute(entry)) continue;
    // Entries that do not exist or cannot be resolved are not usable.
    if (await leadsInto(projectRoot, entry).catch(() => true)) continue;
    directories.push(entry);
  }
  return directories;
}

/**
 * Finds a scanner outside the scanned project. The result keeps symbolic links
 * because version managers choose the program by the name of the link.
 */
export async function resolveToolPath(
  command: string,
  root: string,
  environment: ToolPathEnvironment,
  platform: NodeJS.Platform = process.platform,
  home: string = homedir()
): Promise<string | null> {
  // Windows can start only these types without a shell.
  const names =
    platform === "win32"
      ? (environment.PATHEXT ?? ".COM;.EXE")
          .split(";")
          .filter((extension) => /^\.(?:com|exe)$/i.test(extension))
          .map((extension) => `${command}${extension}`)
      : [command];
  const projectRoot = await untrustedRoot(root, home);
  for (const directory of await trustedPathDirectories(
    root,
    environment,
    platform,
    home
  )) {
    for (const name of names) {
      const candidate = join(directory, name);
      try {
        if (!(await stat(candidate)).isFile()) continue;
        if (platform !== "win32") await access(candidate, constants.X_OK);
        if (isInside(projectRoot, await realpath(candidate))) continue;
        return candidate;
      } catch {
        // Not a usable program, try the next one.
      }
    }
  }
  return null;
}
