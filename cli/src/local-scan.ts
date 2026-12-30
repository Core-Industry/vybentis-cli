import { lstat, readFile, readdir, realpath } from "node:fs/promises";
import { basename, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import {
  completeScanSchema,
  RULE_PACK_VERSION,
  type Category,
  type CategoryCoverage,
  type CompleteScan,
  type EngineResult,
  type Finding,
  type Locale,
  type Severity
} from "@vybentis/contracts";
import {
  evaluateReadinessAssessment,
  normalizeFinding,
  runRepositoryTools,
  scanFirstPartyRepository,
  type RepositoryToolRunner,
  type ScanFile
} from "@vybentis/scanner-core";

import type { CliConfig } from "./config.js";

const ignoredDirectories = new Set([
  ".git",
  ".next",
  ".turbo",
  "coverage",
  "dist",
  "node_modules"
]);
const textFile =
  /(?:^|\/)(?:Dockerfile|Procfile|\.env(?:\.[^/]+)?|[^/]+\.(?:[cm]?[jt]sx?|json|ya?ml|toml|sql|rules|conf|config|properties|xml|gradle|tf|md))$/i;
const severityValue: Readonly<Record<Severity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};
const opengrepConfigPath = fileURLToPath(
  new URL("../assets/opengrep-rules.yml", import.meta.url)
);

export type LocalScanResult = Readonly<{
  scan: CompleteScan;
  locale: Locale;
  partial: boolean;
  failedPolicy: boolean;
  requiredCoverageMissing: readonly Category[];
  engines: readonly EngineResult[];
}>;

function globExpression(pattern: string): RegExp {
  let expression = "^";
  for (let index = 0; index < pattern.length; index += 1) {
    const character = pattern[index];
    if (character === undefined) continue;
    if (character === "*") {
      if (pattern[index + 1] === "*") {
        index += 1;
        expression += ".*";
      } else {
        expression += "[^/]*";
      }
    } else if (character === "?") {
      expression += "[^/]";
    } else {
      expression += character.replace(/[|\\{}()[\]^$+?.]/g, "\\$&");
    }
  }
  return new RegExp(`${expression}$`);
}

function pathSelected(
  path: string,
  include: readonly RegExp[],
  exclude: readonly RegExp[]
): boolean {
  return (
    (include.length === 0 || include.some((pattern) => pattern.test(path))) &&
    !exclude.some((pattern) => pattern.test(path))
  );
}

async function collectFiles(
  root: string,
  repository: CliConfig["repository"],
  locale: Locale
): Promise<{
  files: ScanFile[];
  fileCoverage: { omittedFileCount: number; reasons: string[] };
}> {
  const files: ScanFile[] = [];
  const omissionReasons = new Set<string>();
  let omittedFileCount = 0;
  let visited = 0;
  let bytes = 0;
  const rootReal = await realpath(root);
  const prefix = rootReal.endsWith(sep) ? rootReal : `${rootReal}${sep}`;
  const include = (repository?.include ?? []).map(globExpression);
  const exclude = (repository?.exclude ?? []).map(globExpression);
  const omit = (reason: "symlink" | "large" | "budget" | "nul" | "utf8") => {
    omittedFileCount += 1;
    const copy =
      locale === "de"
        ? {
            symlink:
              "symbolische Links liegen außerhalb des sicheren lokalen Scan Umfangs",
            large: "Kandidatendateien über 1 MB",
            budget:
              "das Textbudget des Repository Scans von 30 MB wurde überschritten",
            nul: "Kandidatendateien mit NUL Bytes",
            utf8: "Kandidatendateien ohne gültige UTF 8 Kodierung"
          }
        : {
            symlink: "symbolic links are outside the safe local scan scope",
            large: "candidate files larger than 1 MB",
            budget: "the 30 MB repository text budget was exceeded",
            nul: "candidate files containing NUL bytes",
            utf8: "candidate files without valid UTF 8 encoding"
          };
    omissionReasons.add(copy[reason]);
  };
  const visit = async (directory: string): Promise<void> => {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      visited += 1;
      if (visited > 20_000) throw new Error("repository_file_limit_exceeded");
      const absolute = resolve(directory, entry.name);
      const path = relative(rootReal, absolute).replaceAll("\\", "/");
      if (entry.isSymbolicLink()) {
        if (
          !ignoredDirectories.has(entry.name) &&
          pathSelected(path, include, exclude)
        ) {
          omit("symlink");
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (!ignoredDirectories.has(entry.name)) await visit(absolute);
        continue;
      }
      if (
        !entry.isFile() ||
        !textFile.test(path) ||
        !pathSelected(path, include, exclude)
      )
        continue;
      const safeReal = await realpath(absolute);
      if (!safeReal.startsWith(prefix)) continue;
      const metadata = await lstat(safeReal);
      if (metadata.size > 1_000_000) {
        omit("large");
        continue;
      }
      if (bytes + metadata.size > 30_000_000) {
        omit("budget");
        continue;
      }
      const content = await readFile(safeReal);
      if (content.includes(0)) {
        omit("nul");
        continue;
      }
      try {
        files.push({
          path,
          content: new TextDecoder("utf8", { fatal: true }).decode(content)
        });
        bytes += metadata.size;
      } catch {
        omit("utf8");
      }
    }
  };
  await visit(rootReal);
  return {
    files,
    fileCoverage: {
      omittedFileCount,
      reasons: [...omissionReasons]
    }
  };
}

function coverage(
  engines: readonly EngineResult[],
  locale: Locale
): CategoryCoverage[] {
  const state = new Map(engines.map((engine) => [engine.engine.name, engine]));
  const firstPartyEngine = state.get("vybentis-repository");
  const firstParty = firstPartyEngine?.coverage === "completed";
  const security = engines.every((engine) => engine.coverage === "completed");
  const engineReason = (engine: EngineResult | undefined) =>
    engine
      ? `${engine.engine.name}: ${engine.coverageReason ?? engine.coverage}`
      : locale === "de"
        ? "Engine nicht verfügbar"
        : "engine unavailable";
  const incompleteSecurity = engines
    .filter((engine) => engine.coverage !== "completed")
    .map(engineReason)
    .join("; ");
  const item = (
    category: CategoryCoverage["category"],
    complete: boolean,
    reason: string
  ): CategoryCoverage =>
    complete
      ? { category, state: "completed", reason }
      : { category, state: "incomplete", reason };
  const localUrlEvidenceUnavailable =
    locale === "de"
      ? "Der lokale Repository Modus ruft die für diese Kategorie erforderliche Live URL Evidenz nicht ab."
      : "Local repository mode does not fetch the live URL evidence required for this category.";
  const securityCoverage = item(
    "security",
    security,
    security
      ? locale === "de"
        ? "Alle installierten lokalen Security Engines wurden vollständig ausgeführt."
        : "All installed local security engines completed."
      : locale === "de"
        ? `Mindestens eine lokale Security Engine wurde nicht vollständig ausgeführt: ${incompleteSecurity}`
        : `One or more local security engines did not complete: ${incompleteSecurity}`
  );
  const privacyCoverage: CategoryCoverage = {
    category: "privacy",
    state: "not_tested",
    reason:
      locale === "de"
        ? `Regelpaket ${RULE_PACK_VERSION} enthält keine deterministischen Datenschutzregeln. Datenschutz wurde nicht geprüft.`
        : `Rule Pack ${RULE_PACK_VERSION} contains no deterministic privacy rules. Privacy was not tested.`
  };
  const reliabilityCoverage = item(
    "reliability",
    firstParty,
    firstParty
      ? locale === "de"
        ? "Die lokalen Vybentis Reliability Regeln wurden vollständig ausgeführt."
        : "Vybentis local reliability rules completed."
      : locale === "de"
        ? `Die lokalen Vybentis Reliability Regeln wurden nicht vollständig ausgeführt: ${engineReason(firstPartyEngine)}`
        : `Vybentis local reliability rules did not complete: ${engineReason(firstPartyEngine)}`
  );
  const codeQualityCoverage: CategoryCoverage = {
    category: "code_quality",
    state: "not_tested",
    reason:
      locale === "de"
        ? `Regelpaket ${RULE_PACK_VERSION} enthält keine deterministischen Codequalitätsregeln. Codequalität wurde nicht geprüft.`
        : `Rule Pack ${RULE_PACK_VERSION} contains no deterministic code quality rules. Code quality was not tested.`
  };
  return [
    securityCoverage,
    privacyCoverage,
    reliabilityCoverage,
    {
      category: "seo",
      state: "not_tested",
      reason: localUrlEvidenceUnavailable
    },
    {
      category: "ai_readiness",
      state: "not_tested",
      reason: localUrlEvidenceUnavailable
    },
    {
      category: "accessibility",
      state: "not_tested",
      reason: localUrlEvidenceUnavailable
    },
    {
      category: "performance",
      state: "not_tested",
      reason: localUrlEvidenceUnavailable
    },
    codeQualityCoverage
  ];
}

function filterEngineFindings(
  engines: readonly EngineResult[],
  includeRules: readonly string[],
  excludeRules: readonly string[]
): EngineResult[] {
  const included = new Set(includeRules);
  const excluded = new Set(excludeRules);
  return engines.map((engine) => ({
    ...engine,
    findings: engine.findings.filter(
      ({ ruleId }) =>
        (included.size === 0 || included.has(ruleId)) && !excluded.has(ruleId)
    )
  }));
}

export async function scanLocalRepository(input: {
  root: string;
  config: CliConfig;
  locale: Locale;
  now: string;
  scanId: string;
  projectId: string;
  entitlementId: string;
  findingId(): string;
  toolRunner?: RepositoryToolRunner;
}): Promise<LocalScanResult> {
  const root = await realpath(input.root);
  const collected = await collectFiles(
    root,
    input.config.repository,
    input.locale
  );
  const firstParty = await scanFirstPartyRepository(
    {
      files: collected.files,
      fileCoverage: collected.fileCoverage,
      observedAt: input.now
    },
    input.locale
  );
  const external = await runRepositoryTools(
    root,
    input.now,
    input.locale,
    input.toolRunner,
    330_000,
    opengrepConfigPath
  );
  const engines = filterEngineFindings(
    [firstParty, ...external],
    input.config.include_rules,
    input.config.exclude_rules
  );
  const findings: Finding[] = engines.flatMap((engine) =>
    engine.findings.map((finding) =>
      normalizeFinding(finding, {
        findingId: input.findingId(),
        scanId: input.scanId,
        projectId: input.projectId,
        observedAt: input.now
      })
    )
  );
  const requiredCategories = input.config.policy?.require_categories ?? [
    "security"
  ];
  const scanCoverage = coverage(engines, input.locale);
  const requiredCoverageMissing = requiredCategories.filter(
    (category) =>
      scanCoverage.find((item) => item.category === category)?.state !==
      "completed"
  );
  const assessment = evaluateReadinessAssessment({
    profile: "complete",
    findings,
    coverage: scanCoverage
  });
  const scan = completeScanSchema.parse({
    id: input.scanId,
    project_id: input.projectId,
    entitlement_id: input.entitlementId,
    profile: "complete",
    target:
      input.config.targets?.url ??
      // The full path would put the name of the system user into reports.
      new URL(`file:///${encodeURIComponent(basename(root))}/`).toString(),
    state: assessment.scores.status === "complete" ? "completed" : "partial",
    launch_gate: assessment.launchGate.gate,
    launch_gate_decision: {
      gate: assessment.launchGate.gate,
      blocker_rule_ids: assessment.launchGate.blockerRuleIds,
      review_rule_ids: assessment.launchGate.reviewRuleIds,
      coverage_complete: assessment.launchGate.coverageComplete
    },
    coverage: scanCoverage,
    findings: findings.map((finding) => ({
      id: finding.id,
      fingerprint: finding.fingerprint,
      scan_id: finding.scanId,
      project_id: finding.projectId,
      rule_id: finding.ruleId,
      rule_version: finding.ruleVersion,
      engine: finding.engine,
      category: finding.category,
      severity: finding.severity,
      confidence: finding.confidence,
      state: finding.state,
      title: finding.title,
      evidence: finding.evidence.map((evidence) => ({
        kind: evidence.kind,
        asset_identity: evidence.assetIdentity,
        ...(evidence.location ? { location: evidence.location } : {}),
        stable_location: evidence.stableLocation,
        ...(evidence.excerpt ? { excerpt: evidence.excerpt } : {}),
        ...(evidence.hash ? { hash: evidence.hash } : {}),
        observed_at: evidence.observedAt
      })),
      remediation: finding.remediation,
      standards: finding.standards,
      first_seen_at: finding.firstSeenAt,
      last_seen_at: finding.lastSeenAt
    })),
    rule_pack_version: RULE_PACK_VERSION,
    scoring_policy_version: assessment.scores.policyVersion,
    scores: {
      policy_version: assessment.scores.policyVersion,
      status: assessment.scores.status,
      overall: assessment.scores.overall,
      eligible_weight: assessment.scores.eligibleWeight,
      applicable_weight: assessment.scores.applicableWeight,
      categories: assessment.scores.categories
    },
    is_rescan: false,
    created_at: input.now,
    completed_at: input.now
  });
  const failOn = input.config.policy?.fail_on ?? "high";
  return {
    scan,
    locale: input.locale,
    partial: assessment.scores.status !== "complete",
    failedPolicy: scan.findings.some(
      (finding) => severityValue[finding.severity] >= severityValue[failOn]
    ),
    requiredCoverageMissing,
    engines
  };
}
