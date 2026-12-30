import { randomUUID } from "node:crypto";
import { lstat, open, rename, unlink } from "node:fs/promises";
import {
  basename,
  dirname,
  join,
  parse,
  relative,
  resolve,
  sep
} from "node:path";

const temporaryPrefix = ".vybentis-output-";

function isPlatformDirectoryAlias(path: string): boolean {
  // macOS exposes /tmp and /var as stable system aliases for /private paths.
  // They are not checkout-controlled parent components.
  return process.platform === "darwin" && (path === "/tmp" || path === "/var");
}

function outputError(reason: string): Error {
  return new Error(`vybentis_output_${reason}`);
}

async function assertSafeOutputParent(parent: string): Promise<void> {
  const root = parse(parent).root;
  const segments = relative(root, parent).split(sep).filter(Boolean);
  let current = root;

  for (const segment of segments) {
    current = join(current, segment);
    const metadata = await lstat(current);
    if (metadata.isSymbolicLink()) {
      if (isPlatformDirectoryAlias(current)) continue;
      throw outputError("parent_symlink");
    }
    if (!metadata.isDirectory()) throw outputError("parent_not_directory");
  }
}

async function assertSafeExistingTarget(target: string): Promise<void> {
  try {
    const metadata = await lstat(target);
    if (metadata.isSymbolicLink()) throw outputError("symlink");
    if (!metadata.isFile()) throw outputError("not_regular_file");
  } catch (error) {
    if (
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      error.code === "ENOENT"
    ) {
      return;
    }
    throw error;
  }
}

async function syncDirectory(parent: string): Promise<void> {
  const handle = await open(parent, "r");
  try {
    await handle.sync();
  } catch (error) {
    // macOS and some network file systems do not support fsync on directories.
    if (!(
      typeof error === "object" &&
      error !== null &&
      "code" in error &&
      (error.code === "EINVAL" || error.code === "ENOTSUP")
    )) {
      throw error;
    }
  } finally {
    await handle.close();
  }
}

/**
 * Writes a scan report without ever opening the final path for writing.
 *
 * The report is first fsynced into a private, exclusive temporary file in a
 * verified directory. Renaming that file replaces a final symlink or hardlink
 * as a directory entry, rather than following the link or mutating its inode.
 */
export async function writePrivateOutput(
  requestedPath: string,
  contents: string
): Promise<string> {
  const target = resolve(requestedPath);
  const parent = dirname(target);
  const name = basename(target);
  if (!name || name === "." || name === sep) throw outputError("invalid_path");

  await assertSafeOutputParent(parent);
  await assertSafeExistingTarget(target);

  const temporary = join(
    parent,
    `${temporaryPrefix}${name}-${randomUUID()}.tmp`
  );
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  let temporaryExists = false;

  try {
    handle = await open(temporary, "wx", 0o600);
    temporaryExists = true;
    const metadata = await handle.stat();
    if (!metadata.isFile() || metadata.nlink !== 1) {
      throw outputError("temporary_file_invalid");
    }
    await handle.chmod(0o600);
    await handle.writeFile(contents, { encoding: "utf8" });
    await handle.sync();
    await handle.close();
    handle = undefined;

    // Re-check immediately before the atomic directory entry replacement.
    await assertSafeOutputParent(parent);
    await rename(temporary, target);
    temporaryExists = false;
    await syncDirectory(parent);
    return target;
  } finally {
    if (handle) await handle.close();
    if (temporaryExists) await unlink(temporary).catch(() => undefined);
  }
}
