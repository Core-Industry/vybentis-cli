import type {
  RepositoryScanInput,
  RepositoryScanLimits,
  ScanFile
} from "./engine.js";

export const defaultRepositoryScanLimits = {
  maxFiles: 10_000,
  maxFileBytes: 1_000_000,
  maxTotalBytes: 30_000_000,
  maxFindings: 500,
  maxFindingsPerRule: 100
} as const;

const hardRepositoryScanLimits = {
  maxFiles: 20_000,
  maxFileBytes: 30_000_000,
  maxTotalBytes: 30_000_000,
  maxFindings: 1_000,
  maxFindingsPerRule: 500
} as const;

export type ResolvedRepositoryScanLimits = Readonly<{
  maxFiles: number;
  maxFileBytes: number;
  maxTotalBytes: number;
  maxFindings: number;
  maxFindingsPerRule: number;
}>;

export type SelectedRepositoryFiles = Readonly<{
  files: readonly ScanFile[];
  omittedFileCount: number;
  omissionReasons: readonly string[];
  limits: ResolvedRepositoryScanLimits;
}>;

function boundedLimit(
  value: number | undefined,
  fallback: number,
  hardMaximum: number
): number {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new Error("repository_scan_limit_invalid");
  }
  return Math.min(value, hardMaximum);
}

export function resolveRepositoryScanLimits(
  input: RepositoryScanLimits | undefined
): ResolvedRepositoryScanLimits {
  const maxFindings = boundedLimit(
    input?.maxFindings,
    defaultRepositoryScanLimits.maxFindings,
    hardRepositoryScanLimits.maxFindings
  );
  return {
    maxFiles: boundedLimit(
      input?.maxFiles,
      defaultRepositoryScanLimits.maxFiles,
      hardRepositoryScanLimits.maxFiles
    ),
    maxFileBytes: boundedLimit(
      input?.maxFileBytes,
      defaultRepositoryScanLimits.maxFileBytes,
      hardRepositoryScanLimits.maxFileBytes
    ),
    maxTotalBytes: boundedLimit(
      input?.maxTotalBytes,
      defaultRepositoryScanLimits.maxTotalBytes,
      hardRepositoryScanLimits.maxTotalBytes
    ),
    maxFindings,
    maxFindingsPerRule: Math.min(
      maxFindings,
      boundedLimit(
        input?.maxFindingsPerRule,
        defaultRepositoryScanLimits.maxFindingsPerRule,
        hardRepositoryScanLimits.maxFindingsPerRule
      )
    )
  };
}

function validateUpstreamCoverage(input: RepositoryScanInput): void {
  if (
    input.fileCoverage !== undefined &&
    (!Number.isSafeInteger(input.fileCoverage.omittedFileCount) ||
      input.fileCoverage.omittedFileCount < 0 ||
      input.fileCoverage.reasons.some((reason) => reason.trim().length === 0))
  ) {
    throw new Error("repository_file_coverage_invalid");
  }
}

export function selectRepositoryScanFiles(
  input: RepositoryScanInput
): SelectedRepositoryFiles {
  validateUpstreamCoverage(input);
  const limits = resolveRepositoryScanLimits(input.limits);
  const selected: ScanFile[] = [];
  const reasons = new Set(input.fileCoverage?.reasons ?? []);
  let omittedFileCount = input.fileCoverage?.omittedFileCount ?? 0;
  let totalBytes = 0;

  for (const file of input.files) {
    if (selected.length >= limits.maxFiles) {
      omittedFileCount += 1;
      reasons.add("scanner_file_count_limit");
      continue;
    }
    const bytes = Buffer.byteLength(file.content, "utf8");
    if (bytes > limits.maxFileBytes) {
      omittedFileCount += 1;
      reasons.add("scanner_file_size_limit");
      continue;
    }
    if (totalBytes + bytes > limits.maxTotalBytes) {
      omittedFileCount += 1;
      reasons.add("scanner_total_byte_limit");
      continue;
    }
    if (file.content.includes("\0")) {
      omittedFileCount += 1;
      reasons.add("scanner_binary_content");
      continue;
    }
    selected.push(file);
    totalBytes += bytes;
  }

  return {
    files: selected,
    omittedFileCount,
    omissionReasons: [...reasons].sort(),
    limits
  };
}
