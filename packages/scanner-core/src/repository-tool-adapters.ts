import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, open, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";

import type {
  Confidence,
  EngineResult,
  FindingEvidence,
  Locale,
  RawFinding,
  Severity
} from "@vybentis/contracts";
import { repositoryRules } from "@vybentis/rules";
import { z } from "zod";

import { resolveToolPath, trustedPathDirectories } from "./tool-path.js";

export type ToolResult = Readonly<{
  exitCode: number;
  stdout: string;
  stderr: string;
}>;

export interface RepositoryToolRunner {
  /**
   * Finds the program to start for a command. Returns null when it is not
   * installed outside the scanned project. Runners that do not start programs
   * by name can leave this out.
   */
  resolve?(command: string, root: string): Promise<string | null>;
  run(
    command: string,
    args: readonly string[],
    options: Readonly<{
      cwd: string;
      timeoutMs: number;
      maxOutputBytes: number;
    }>
  ): Promise<ToolResult>;
}

export function repositoryToolEnvironment(
  environment: Readonly<{ PATH?: string }>,
  cacheDirectory: string
): NodeJS.ProcessEnv {
  return {
    PATH: environment.PATH,
    XDG_CACHE_HOME: cacheDirectory,
    NO_COLOR: "1"
  };
}

export const processToolRunner: RepositoryToolRunner = {
  resolve(command, root) {
    return resolveToolPath(command, root, process.env);
  },
  async run(command, args, options) {
    // A bare name could start a program from the scanned project.
    if (!isAbsolute(command)) {
      throw new Error("repository_tool_path_not_absolute");
    }
    const path = (await trustedPathDirectories(options.cwd, process.env)).join(
      delimiter
    );
    // A fixed path in a shared temporary directory could be prepared by
    // another user, so every run gets its own private cache directory.
    const cacheDirectory = await mkdtemp(
      join(tmpdir(), "vybentis-tool-cache-")
    );
    try {
      return await runProcess(
        command,
        args,
        options,
        // An empty PATH would mean the working directory on some systems.
        repositoryToolEnvironment(path ? { PATH: path } : {}, cacheDirectory)
      );
    } finally {
      await rm(cacheDirectory, {
        recursive: true,
        force: true,
        maxRetries: 3
      }).catch(() => undefined);
    }
  }
};

function runProcess(
  command: string,
  args: readonly string[],
  options: Parameters<RepositoryToolRunner["run"]>[2],
  environment: NodeJS.ProcessEnv
): Promise<ToolResult> {
  return new Promise((resolveResult, reject) => {
    const child = spawn(command, [...args], {
      cwd: options.cwd,
      shell: false,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: environment
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let outputBytes = 0;
    let settled = false;
    const stop = () => {
      child.kill("SIGKILL");
      // Processes started by the tool can keep the pipes open.
      child.stdout.destroy();
      child.stderr.destroy();
    };
    const timer = setTimeout(() => {
      stop();
      if (!settled) {
        settled = true;
        reject(new Error("repository_tool_timeout"));
      }
    }, options.timeoutMs);
    const capture = (target: Buffer[]) => (chunk: Buffer) => {
      outputBytes += chunk.byteLength;
      if (outputBytes > options.maxOutputBytes) {
        stop();
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error("repository_tool_output_limit"));
        }
        return;
      }
      target.push(Buffer.from(chunk));
    };
    child.stdout.on("data", capture(stdout));
    child.stderr.on("data", capture(stderr));
    child.once("error", (error) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(error);
      }
    });
    child.once("close", (exitCode) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolveResult({
          exitCode: exitCode ?? 1,
          stdout: Buffer.concat(stdout).toString("utf8"),
          stderr: Buffer.concat(stderr).toString("utf8")
        });
      }
    });
  });
}

export type RepositoryTool = Readonly<{
  command: string;
  label: string;
  versionArgs: readonly string[];
  expectedVersion: string;
}>;

export const repositoryTools = {
  gitleaks: {
    command: "gitleaks",
    label: "Gitleaks",
    versionArgs: ["version"],
    expectedVersion: "8.30.0"
  },
  osvScanner: {
    command: "osv-scanner",
    label: "OSV Scanner",
    versionArgs: ["--version"],
    expectedVersion: "2.5.1"
  },
  opengrep: {
    command: "opengrep",
    label: "Opengrep",
    versionArgs: ["--version"],
    expectedVersion: "1.27.1"
  }
} as const satisfies Readonly<Record<string, RepositoryTool>>;

/** Reported when a tool is missing or its version could not be read. */
export const UNKNOWN_TOOL_VERSION = "0.0.0";

const VERSION_PROBE_TIMEOUT_MS = 10_000;

export type RepositoryToolProbe =
  | Readonly<{ state: "matched"; executable: string }>
  | Readonly<{ state: "mismatched"; version: string }>
  | Readonly<{ state: "unrecognized" }>
  | Readonly<{ state: "exit_failure"; exitCode: number }>
  | Readonly<{ state: "missing" }>
  | Readonly<{ state: "timeout" }>
  | Readonly<{ state: "failed" }>;

/** Reads the version of an installed tool without scanning anything. */
export async function probeRepositoryTool(
  tool: RepositoryTool,
  runner: RepositoryToolRunner,
  cwd: string,
  timeoutMs = VERSION_PROBE_TIMEOUT_MS
): Promise<RepositoryToolProbe> {
  try {
    const executable = runner.resolve
      ? await runner.resolve(tool.command, cwd)
      : tool.command;
    if (executable === null) return { state: "missing" };
    const result = await runner.run(executable, tool.versionArgs, {
      cwd,
      timeoutMs: Math.min(timeoutMs, VERSION_PROBE_TIMEOUT_MS),
      maxOutputBytes: 100_000
    });
    if (result.exitCode !== 0) {
      return { state: "exit_failure", exitCode: result.exitCode };
    }
    // Only the first version counts. Later ones can belong to components or
    // to an update notice.
    const version =
      /\bv?(\d{1,6}\.\d{1,6}\.\d{1,6}(?:[-+][0-9A-Za-z.+-]{1,40})?)(?![0-9A-Za-z])/.exec(
        `${result.stdout}\n${result.stderr}`
      )?.[1];
    if (version === undefined) return { state: "unrecognized" };
    return version === tool.expectedVersion
      ? { state: "matched", executable }
      : { state: "mismatched", version };
  } catch (error) {
    if (!(error instanceof Error)) return { state: "failed" };
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return { state: "missing" };
    }
    return {
      state: error.message === "repository_tool_timeout" ? "timeout" : "failed"
    };
  }
}

const gitleaksFindingSchema = z
  .object({
    RuleID: z.string().optional(),
    Description: z.string().optional(),
    File: z.string().min(1),
    StartLine: z.number().int().positive().optional(),
    Fingerprint: z.string().optional()
  })
  .passthrough();

const osvOutputSchema = z
  .object({
    results: z
      .array(
        z
          .object({
            source: z.object({ path: z.string().min(1) }).passthrough(),
            packages: z.array(z.unknown()).min(1)
          })
          .passthrough()
      )
      .min(1)
  })
  .passthrough();

const osvPackageSchema = z
  .object({
    package: z
      .object({
        name: z.string().trim().min(1),
        version: z.string().trim().min(1).optional(),
        ecosystem: z.string().trim().min(1).optional(),
        commit: z.string().trim().min(1).optional()
      })
      .passthrough()
      .refine(({ version, ecosystem, commit }) =>
        Boolean((version && ecosystem) || commit)
      ),
    vulnerabilities: z
      .array(
        z
          .object({
            id: z.string().min(1),
            summary: z.string().optional(),
            severity: z
              .array(z.object({ score: z.string().optional() }).passthrough())
              .optional()
          })
          .passthrough()
      )
      .optional()
  })
  .passthrough();

const opengrepOutputSchema = z
  .object({
    results: z
      .array(
        z
          .object({
            check_id: z.string().min(1),
            path: z.string().min(1),
            start: z
              .object({ line: z.number().int().positive() })
              .passthrough(),
            extra: z
              .object({
                message: z.string().optional(),
                severity: z.string().optional(),
                lines: z.string().optional()
              })
              .passthrough()
          })
          .passthrough()
      )
      .optional()
  })
  .passthrough();

async function readBoundedTextFile(
  path: string,
  maxBytes: number
): Promise<string> {
  const file = await open(path, "r");
  try {
    const buffer = Buffer.allocUnsafe(maxBytes + 1);
    let offset = 0;
    while (offset < buffer.byteLength) {
      const { bytesRead } = await file.read(
        buffer,
        offset,
        buffer.byteLength - offset,
        offset
      );
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > maxBytes) throw new Error("repository_tool_report_limit");
    return buffer.subarray(0, offset).toString("utf8");
  } finally {
    await file.close();
  }
}

function hash(value: string): `sha256:${string}` {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function canonicalToolAnchor(value: string): string {
  return value
    .trim()
    .replaceAll("\\", "/")
    .replace(/^\.\//, "")
    .replace(/:\d+(?::\d+)?$/, "")
    .replace(/\s+/g, " ");
}

function relativePath(root: string, path: string): string {
  const normalizedRoot = root.replaceAll("\\", "/").replace(/\/$/, "");
  const normalizedPath = path.replaceAll("\\", "/");
  return normalizedPath.startsWith(`${normalizedRoot}/`)
    ? normalizedPath.slice(normalizedRoot.length + 1)
    : normalizedPath.replace(/^\.\//, "");
}

function finding(input: {
  rule: (typeof repositoryRules)[keyof typeof repositoryRules];
  engine: string;
  engineVersion: string;
  locale: Locale;
  observedAt: string;
  path: string;
  line: number;
  titleSuffix?: string;
  severity?: Severity;
  confidence?: Confidence;
  fingerprint?: string;
  excerpt?: string;
  additionalEvidence?: readonly FindingEvidence[];
}): RawFinding {
  return {
    ruleId: input.rule.id,
    ruleVersion: input.rule.version,
    engine: { name: input.engine, version: input.engineVersion },
    category: input.rule.category,
    severity: input.severity ?? input.rule.severity,
    confidence: input.confidence ?? input.rule.defaultConfidence,
    title: `${input.rule.title[input.locale]}${input.titleSuffix ? `: ${input.titleSuffix}` : ""}`,
    evidence: [
      {
        kind: "repository_tool_result",
        assetIdentity: input.path,
        location: `${input.path}:${input.line}`,
        stableLocation: `${input.path}:${input.line}`,
        ...(input.excerpt ? { excerpt: input.excerpt.slice(0, 300) } : {}),
        ...(input.fingerprint ? { hash: hash(input.fingerprint) } : {}),
        observedAt: input.observedAt
      },
      ...(input.additionalEvidence ?? [])
    ],
    remediation: {
      summary: input.rule.remediation[input.locale],
      verification: input.rule.verification.map((step) => step[input.locale])
    },
    standards: input.rule.standards
  };
}

function incomplete(
  engine: string,
  version: string,
  reason: string
): EngineResult {
  return {
    engine: { name: engine, version },
    coverage: "incomplete",
    coverageReason: reason,
    findings: []
  };
}

/** Returns the program to run, or an incomplete result if it cannot be used. */
async function verifyTool(
  tool: RepositoryTool,
  runner: RepositoryToolRunner,
  root: string,
  timeoutMs: number
): Promise<string | EngineResult> {
  const probe = await probeRepositoryTool(tool, runner, root, timeoutMs);
  const result = (reason: string, version = UNKNOWN_TOOL_VERSION) =>
    incomplete(tool.command, version, `${tool.label} ${reason}`);
  switch (probe.state) {
    case "matched":
      return probe.executable;
    case "mismatched":
      return result(
        `${probe.version} is installed, but version ${tool.expectedVersion} is required. It was not run.`,
        probe.version.replace(/[-+].*$/, "")
      );
    case "missing":
      return result("is not installed.");
    case "unrecognized":
      return result("did not report a recognizable version. It was not run.");
    case "timeout":
      return result("did not report its version in time. It was not run.");
    default:
      return result("could not be executed.");
  }
}

function remainingTime(startedAt: number, timeoutMs: number): number {
  return Math.max(1, Math.floor(timeoutMs - (performance.now() - startedAt)));
}

export async function runGitleaks(
  root: string,
  observedAt: string,
  locale: Locale,
  runner: RepositoryToolRunner = processToolRunner,
  timeoutMs = 90_000
): Promise<EngineResult> {
  const version = repositoryTools.gitleaks.expectedVersion;
  const startedAt = performance.now();
  const executable = await verifyTool(
    repositoryTools.gitleaks,
    runner,
    root,
    timeoutMs
  );
  if (typeof executable !== "string") return executable;
  const report = resolve(root, `.vybentis-gitleaks-${randomUUID()}.json`);
  try {
    const result = await runner.run(
      executable,
      [
        "dir",
        root,
        "--report-format",
        "json",
        "--report-path",
        report,
        "--exit-code",
        "0",
        "--no-banner",
        "--redact=100"
      ],
      {
        cwd: root,
        timeoutMs: remainingTime(startedAt, timeoutMs),
        maxOutputBytes: 2_000_000
      }
    );
    if (result.exitCode !== 0) {
      return incomplete("gitleaks", version, "Gitleaks did not complete.");
    }
    const body: unknown = JSON.parse(
      await readBoundedTextFile(report, 10_000_000)
    );
    const matches = z.array(gitleaksFindingSchema).parse(body);
    return {
      engine: { name: "gitleaks", version },
      coverage: "completed",
      findings: matches.map((match) => {
        const titleSuffix = match.Description ?? match.RuleID;
        const path = relativePath(root, match.File);
        return finding({
          rule: repositoryRules.detectedSecret,
          engine: "gitleaks",
          engineVersion: version,
          locale,
          observedAt,
          path,
          line: match.StartLine ?? 1,
          ...(titleSuffix ? { titleSuffix } : {}),
          fingerprint: canonicalToolAnchor(
            match.Fingerprint ??
              `${match.RuleID ?? "secret"}:${path}:${match.Description ?? "detected"}`
          )
        });
      })
    };
  } catch {
    return incomplete("gitleaks", version, "Gitleaks could not be executed.");
  } finally {
    await rm(report, { force: true });
  }
}

function cvssV3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const metrics = Object.fromEntries(
    vector
      .split("/")
      .slice(1)
      .map((part) => part.split(":", 2))
      .filter((part): part is [string, string] => part.length === 2)
  );
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[metrics.AV ?? ""];
  const ac = { L: 0.77, H: 0.44 }[metrics.AC ?? ""];
  const ui = { N: 0.85, R: 0.62 }[metrics.UI ?? ""];
  const scope = metrics.S;
  const pr =
    scope === "C"
      ? { N: 0.85, L: 0.68, H: 0.5 }[metrics.PR ?? ""]
      : { N: 0.85, L: 0.62, H: 0.27 }[metrics.PR ?? ""];
  const impactWeight = (value: string | undefined) =>
    ({ N: 0, L: 0.22, H: 0.56 })[value ?? ""];
  const confidentiality = impactWeight(metrics.C);
  const integrity = impactWeight(metrics.I);
  const availability = impactWeight(metrics.A);
  if (
    av === undefined ||
    ac === undefined ||
    ui === undefined ||
    pr === undefined ||
    confidentiality === undefined ||
    integrity === undefined ||
    availability === undefined ||
    (scope !== "U" && scope !== "C")
  ) {
    return null;
  }

  const impactBase =
    1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
  const impact =
    scope === "U"
      ? 6.42 * impactBase
      : 7.52 * (impactBase - 0.029) - 3.25 * (impactBase - 0.02) ** 15;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  const raw =
    scope === "U"
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);
  return Math.ceil((raw - Number.EPSILON) * 10) / 10;
}

function osvSeverity(
  scores: readonly { score?: string | undefined }[] | undefined
): Severity {
  const numericScores =
    scores
      ?.flatMap((entry) => {
        const value = entry.score?.trim();
        if (!value) return [];
        const vectorScore = cvssV3BaseScore(value);
        if (vectorScore !== null) return [vectorScore];
        if (!/^(?:10(?:\.0)?|[0-9](?:\.\d+)?)$/.test(value)) return [];
        const numeric = Number(value);
        return numeric >= 0 && numeric <= 10 ? [numeric] : [];
      })
      .filter(Number.isFinite) ?? [];
  const score = numericScores.length > 0 ? Math.max(...numericScores) : 7;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

function firstCvssScore(
  scores: readonly { score?: string | undefined }[] | undefined
): Readonly<{ score: number; vector?: string }> | undefined {
  for (const entry of scores ?? []) {
    const value = entry.score?.trim();
    if (!value) continue;
    const vectorScore = cvssV3BaseScore(value);
    if (vectorScore !== null) return { score: vectorScore, vector: value };
    if (/^(?:10(?:\.0)?|[0-9](?:\.\d+)?)$/.test(value)) {
      const numeric = Number(value);
      if (numeric >= 0 && numeric <= 10) return { score: numeric };
    }
  }
  return undefined;
}

export async function runOsvScanner(
  root: string,
  observedAt: string,
  locale: Locale,
  runner: RepositoryToolRunner = processToolRunner,
  timeoutMs = 120_000
): Promise<EngineResult> {
  const version = repositoryTools.osvScanner.expectedVersion;
  const startedAt = performance.now();
  const executable = await verifyTool(
    repositoryTools.osvScanner,
    runner,
    root,
    timeoutMs
  );
  if (typeof executable !== "string") return executable;
  try {
    const result = await runner.run(
      executable,
      [
        "scan",
        "source",
        "--format",
        "json",
        "--all-packages",
        "--recursive",
        root
      ],
      {
        cwd: root,
        timeoutMs: remainingTime(startedAt, timeoutMs),
        maxOutputBytes: 10_000_000
      }
    );
    if (![0, 1].includes(result.exitCode)) {
      return incomplete(
        "osv-scanner",
        version,
        result.exitCode === 128
          ? "OSV Scanner found no supported dependency packages. Dependency coverage is incomplete."
          : result.exitCode === 127
            ? `OSV Scanner reported a general tool error (exit code ${result.exitCode}). Dependency coverage is incomplete.`
            : "OSV Scanner did not complete."
      );
    }
    const output = osvOutputSchema.parse(JSON.parse(result.stdout));
    const findings: RawFinding[] = [];
    for (const scanResult of output.results ?? []) {
      const path = relativePath(root, scanResult.source?.path ?? "repository");
      for (const candidate of scanResult.packages ?? []) {
        const dependency = osvPackageSchema.parse(candidate);
        for (const vulnerability of dependency.vulnerabilities ?? []) {
          const packageName = dependency.package?.name?.trim();
          const packageVersion = dependency.package?.version?.trim();
          const packageEcosystem = dependency.package?.ecosystem?.trim();
          const identity = [packageEcosystem, packageName, packageVersion]
            .filter(Boolean)
            .join(":");
          const exactPackageVersionMatch = Boolean(
            packageName && packageVersion && packageEcosystem
          );
          const cvss = firstCvssScore(vulnerability.severity);
          const additionalEvidence: FindingEvidence[] = [
            ...(exactPackageVersionMatch
              ? [
                  {
                    kind: "dependency_coordinate",
                    assetIdentity: path,
                    stableLocation: `dependency:${packageEcosystem}:${packageName}:${packageVersion}`,
                    excerpt: `ecosystem=${packageEcosystem}; package=${packageName}; version=${packageVersion}; exact_match=true`,
                    observedAt
                  }
                ]
              : []),
            {
              kind: "vulnerability_identifier",
              assetIdentity: path,
              stableLocation: `vulnerability:${vulnerability.id}`,
              excerpt: vulnerability.id,
              observedAt
            },
            ...(cvss
              ? [
                  {
                    kind: "vulnerability_cvss",
                    assetIdentity: path,
                    stableLocation: `cvss:${vulnerability.id}`,
                    excerpt: `source=osv; score=${cvss.score}${cvss.vector ? `; vector=${cvss.vector}` : ""}`,
                    observedAt
                  }
                ]
              : []),
            {
              kind: "vulnerability_evidence_quality",
              assetIdentity: path,
              stableLocation: `evidence-quality:${vulnerability.id}`,
              excerpt: `source=osv-scanner; exact_package_version_match=${String(exactPackageVersionMatch)}; confidence=${exactPackageVersionMatch ? "confirmed" : "medium"}`,
              observedAt
            }
          ];
          findings.push(
            finding({
              rule: repositoryRules.vulnerableDependency,
              engine: "osv-scanner",
              engineVersion: version,
              locale,
              observedAt,
              path,
              line: 1,
              titleSuffix: `${vulnerability.id}${identity ? ` in ${identity}` : ""}`,
              severity: exactPackageVersionMatch
                ? osvSeverity(vulnerability.severity)
                : "high",
              confidence: exactPackageVersionMatch ? "confirmed" : "medium",
              fingerprint: `${vulnerability.id}:${identity}:${path}`,
              additionalEvidence,
              ...(vulnerability.summary
                ? { excerpt: vulnerability.summary }
                : {})
            })
          );
        }
      }
    }
    return {
      engine: { name: "osv-scanner", version },
      coverage: "completed",
      findings
    };
  } catch (error) {
    return incomplete(
      "osv-scanner",
      version,
      error instanceof Error && error.message === "repository_tool_timeout"
        ? "OSV Scanner exceeded the isolated time limit. Dependency coverage is incomplete."
        : error instanceof Error &&
            error.message === "repository_tool_output_limit"
          ? "OSV Scanner exceeded the output limit. Dependency coverage is incomplete."
          : "OSV Scanner could not be executed."
    );
  }
}

function opengrepSeverity(value: string | undefined): Severity {
  switch (value?.toUpperCase()) {
    case "ERROR":
    case "CRITICAL":
      return "high";
    case "WARNING":
      return "medium";
    default:
      return "low";
  }
}

export async function runOpengrep(
  root: string,
  observedAt: string,
  locale: Locale,
  runner: RepositoryToolRunner = processToolRunner,
  configPath = "/opt/vybentis/opengrep-rules.yml",
  timeoutMs = 120_000
): Promise<EngineResult> {
  const version = repositoryTools.opengrep.expectedVersion;
  const startedAt = performance.now();
  const executable = await verifyTool(
    repositoryTools.opengrep,
    runner,
    root,
    timeoutMs
  );
  if (typeof executable !== "string") return executable;
  try {
    const result = await runner.run(
      executable,
      [
        "scan",
        "--json",
        "--config",
        configPath,
        "--timeout",
        "10",
        "--max-target-bytes",
        "1000000",
        root
      ],
      {
        cwd: root,
        timeoutMs: remainingTime(startedAt, timeoutMs),
        maxOutputBytes: 10_000_000
      }
    );
    if (![0, 1].includes(result.exitCode)) {
      return incomplete("opengrep", version, "Opengrep did not complete.");
    }
    const output = opengrepOutputSchema.parse(JSON.parse(result.stdout));
    return {
      engine: { name: "opengrep", version },
      coverage: "completed",
      findings: (output.results ?? []).map((match) =>
        finding({
          rule: repositoryRules.staticAnalysis,
          engine: "opengrep",
          engineVersion: version,
          locale,
          observedAt,
          path: relativePath(root, match.path),
          line: match.start.line,
          titleSuffix: match.check_id,
          severity: opengrepSeverity(match.extra.severity),
          fingerprint: canonicalToolAnchor(
            [
              match.check_id,
              relativePath(root, match.path),
              match.extra.lines ?? match.extra.message ?? "detected"
            ].join(":")
          ),
          ...(match.extra.message ? { excerpt: match.extra.message } : {})
        })
      )
    };
  } catch {
    return incomplete("opengrep", version, "Opengrep could not be executed.");
  }
}

export async function runRepositoryTools(
  root: string,
  observedAt: string,
  locale: Locale,
  runner: RepositoryToolRunner = processToolRunner,
  totalTimeoutMs = 330_000,
  opengrepConfigPath = "/opt/vybentis/opengrep-rules.yml"
): Promise<readonly EngineResult[]> {
  const startedAt = performance.now();
  const remaining = () =>
    Math.max(0, Math.floor(totalTimeoutMs - (performance.now() - startedAt)));
  const results: EngineResult[] = [];
  const gitleaksTime = Math.min(90_000, remaining());
  results.push(
    gitleaksTime < 1_000
      ? incomplete(
          "gitleaks",
          UNKNOWN_TOOL_VERSION,
          "Shared scan time budget exhausted."
        )
      : await runGitleaks(root, observedAt, locale, runner, gitleaksTime)
  );
  const osvTime = Math.min(120_000, remaining());
  results.push(
    osvTime < 1_000
      ? incomplete(
          "osv-scanner",
          UNKNOWN_TOOL_VERSION,
          "Shared scan time budget exhausted."
        )
      : await runOsvScanner(root, observedAt, locale, runner, osvTime)
  );
  const opengrepTime = Math.min(120_000, remaining());
  results.push(
    opengrepTime < 1_000
      ? incomplete(
          "opengrep",
          UNKNOWN_TOOL_VERSION,
          "Shared scan time budget exhausted."
        )
      : await runOpengrep(
          root,
          observedAt,
          locale,
          runner,
          opengrepConfigPath,
          opengrepTime
        )
  );
  return results;
}
