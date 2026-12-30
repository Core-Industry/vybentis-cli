import type { EngineResult } from "@vybentis/contracts";

export type ScanFile = Readonly<{
  path: string;
  content: string;
}>;

export type RepositoryFileCoverage = Readonly<{
  omittedFileCount: number;
  reasons: readonly string[];
}>;

export type RepositoryScanLimits = Readonly<{
  maxFiles?: number;
  maxFileBytes?: number;
  maxTotalBytes?: number;
  maxFindings?: number;
  maxFindingsPerRule?: number;
}>;

export type RepositoryScanInput = Readonly<{
  files: readonly ScanFile[];
  observedAt: string;
  /**
   * Omission metadata from a bounded archive or local file collector. Scanner
   * Core combines it with omissions it can observe itself and refuses to call
   * the resulting repository coverage complete.
   */
  fileCoverage?: RepositoryFileCoverage;
  limits?: RepositoryScanLimits;
}>;

export interface EngineAdapter<TInput> {
  readonly name: string;
  readonly version: string;
  scan(input: TInput): Promise<EngineResult>;
}
