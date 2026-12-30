import type {
  Category,
  CheckState,
  CompleteScan,
  Locale
} from "@vybentis/contracts";
import {
  createReportSnapshot,
  renderReportMarkdown,
  renderReportSarif
} from "@vybentis/report";

import type { LocalScanResult } from "./local-scan.js";

export const outputFormats = [
  "human",
  "json",
  "jsonl",
  "markdown",
  "sarif"
] as const;
export type OutputFormat = (typeof outputFormats)[number];

const categoryLabels: Readonly<
  Record<Locale, Readonly<Record<Category, string>>>
> = {
  en: {
    security: "Security",
    privacy: "Privacy and trust",
    reliability: "Reliability",
    seo: "SEO",
    ai_readiness: "AI readiness",
    accessibility: "Accessibility",
    performance: "Performance",
    code_quality: "Code quality"
  },
  de: {
    security: "Sicherheit",
    privacy: "Datenschutz und Vertrauen",
    reliability: "Zuverlässigkeit",
    seo: "SEO",
    ai_readiness: "KI Auffindbarkeit",
    accessibility: "Barrierefreiheit",
    performance: "Performance",
    code_quality: "Codequalität"
  }
};

const coverageLabels: Readonly<
  Record<Locale, Readonly<Record<CheckState, string>>>
> = {
  en: {
    completed: "completed",
    blocked: "blocked",
    incomplete: "incomplete",
    not_tested: "not tested",
    not_applicable: "not applicable"
  },
  de: {
    completed: "abgeschlossen",
    blocked: "blockiert",
    incomplete: "unvollständig",
    not_tested: "nicht geprüft",
    not_applicable: "nicht anwendbar"
  }
};

const outputCopy = {
  en: {
    title: "Vybentis Local Repository Scan",
    profile: "Profile",
    target: "Target",
    state: "State",
    gate: "Launch gate",
    coverageComplete: "Coverage complete",
    blockerRuleIds: "Blocker rule IDs",
    reviewRuleIds: "Review rule IDs",
    scoreStatus: "Score status",
    overall: "Overall readiness",
    scoringPolicy: "Scoring policy",
    eligibleWeight: "Eligible weight",
    applicableWeight: "Applicable weight",
    categoryScores: "Category scores",
    coverage: "Coverage",
    findings: "Findings",
    fix: "Fix",
    yes: "Yes",
    no: "No",
    none: "None",
    notScored: "Not scored",
    weight: "weight",
    complete: "Complete"
  },
  de: {
    title: "Vybentis Lokaler Repository Scan",
    profile: "Profil",
    target: "Ziel",
    state: "Status",
    gate: "Launch Gate",
    coverageComplete: "Abdeckung vollständig",
    blockerRuleIds: "Blockierende Regel IDs",
    reviewRuleIds: "Review Regel IDs",
    scoreStatus: "Bewertungsstatus",
    overall: "Produktionsreife",
    scoringPolicy: "Bewertungsmodell",
    eligibleWeight: "Bewertetes Gewicht",
    applicableWeight: "Anwendbares Gewicht",
    categoryScores: "Kategoriebewertung",
    coverage: "Abdeckung",
    findings: "Befunde",
    fix: "Behebung",
    yes: "Ja",
    no: "Nein",
    none: "Keine",
    notScored: "Nicht bewertet",
    weight: "Gewicht",
    complete: "Complete"
  }
} as const;

function scoreValue(value: number | null, locale: Locale): string {
  return value === null ? outputCopy[locale].notScored : String(value);
}

function ruleIds(values: readonly string[], locale: Locale): string {
  return values.length > 0 ? values.join(", ") : outputCopy[locale].none;
}

function scanState(value: CompleteScan["state"], locale: Locale): string {
  if (locale === "en") return value;
  if (value === "completed") return "abgeschlossen [completed]";
  if (value === "partial") return "unvollständig [partial]";
  return value;
}

function launchGate(
  value: CompleteScan["launch_gate"],
  locale: Locale
): string {
  const labels = {
    en: {
      blocked: "Blocked",
      review: "Needs work",
      ready: "Ready in observed scope",
      verified: "Ready in verified scope"
    },
    de: {
      blocked: "Blockiert",
      review: "Überarbeitung erforderlich",
      ready: "Im beobachteten Umfang bereit",
      verified: "Im verifizierten Umfang bereit"
    }
  } as const;
  return `${labels[locale][value]} [${value}]`;
}

function scoreStatus(
  value: NonNullable<CompleteScan["scores"]>["status"],
  locale: Locale
): string {
  if (locale === "en") return value;
  const labels = {
    pending: "ausstehend",
    partial: "unvollständig",
    complete: "vollständig",
    unavailable: "nicht verfügbar"
  } as const;
  return `${labels[value]} [${value}]`;
}

function human(result: LocalScanResult): string {
  const { locale, scan } = result;
  const copy = outputCopy[locale];
  const scores = scan.scores;
  if (scores === null) throw new Error("scan_scores_unavailable");
  const decision = scan.launch_gate_decision;
  const lines = [
    copy.title,
    `${copy.profile}: ${copy.complete}`,
    `${copy.target}: ${scan.target}`,
    `${copy.state}: ${scanState(scan.state, locale)}`,
    `${copy.gate}: ${launchGate(decision.gate, locale)}`,
    `${copy.coverageComplete}: ${decision.coverage_complete ? copy.yes : copy.no}`,
    `${copy.blockerRuleIds}: ${ruleIds(decision.blocker_rule_ids, locale)}`,
    `${copy.reviewRuleIds}: ${ruleIds(decision.review_rule_ids, locale)}`,
    `${copy.scoreStatus}: ${scoreStatus(scores.status, locale)}`,
    `${copy.overall}: ${scoreValue(scores.overall, locale)}`,
    `${copy.scoringPolicy}: ${scores.policy_version}`,
    `${copy.eligibleWeight}: ${scores.eligible_weight}`,
    `${copy.applicableWeight}: ${scores.applicable_weight}`,
    "",
    copy.categoryScores,
    ...scores.categories.map(
      (item) =>
        `${categoryLabels[locale][item.category]} [${item.category}]: ${scoreValue(item.score, locale)} | ${coverageLabels[locale][item.coverage]} | ${copy.weight}: ${item.weight}`
    ),
    "",
    copy.coverage,
    ...scan.coverage.map(
      (item) =>
        `${categoryLabels[locale][item.category]} [${item.category}]: ${coverageLabels[locale][item.state]}${item.reason ? ` (${item.reason})` : ""}`
    )
  ];
  if (scan.findings.length > 0) {
    lines.push("", copy.findings);
    for (const finding of scan.findings) {
      lines.push(
        `${finding.severity.toUpperCase()} ${finding.rule_id} ${finding.title}`,
        `  ${finding.evidence[0]?.location ?? finding.evidence[0]?.asset_identity ?? "repository"}`,
        `  ${copy.fix}: ${finding.remediation.summary}`
      );
    }
  }
  return `${lines.join("\n")}\n`;
}

function json(result: LocalScanResult): string {
  return `${JSON.stringify(
    {
      schema_version: "1",
      generated_at: result.scan.completed_at ?? result.scan.created_at,
      locale: result.locale,
      scan: result.scan,
      engines: result.engines.map((engine) => ({
        engine: engine.engine,
        coverage: engine.coverage,
        ...(engine.coverageReason
          ? { coverage_reason: engine.coverageReason }
          : {}),
        finding_count: engine.findings.length
      })),
      required_coverage_missing: result.requiredCoverageMissing
    },
    null,
    2
  )}\n`;
}

function markdownAssessment(result: LocalScanResult): string {
  const { locale, scan } = result;
  const copy = outputCopy[locale];
  const scores = scan.scores;
  if (scores === null) throw new Error("scan_scores_unavailable");
  const decision = scan.launch_gate_decision;
  const heading =
    locale === "de" ? "Launch Gate Entscheidung" : "Launch gate decision";
  return [
    `## ${heading}`,
    "",
    `* ${copy.gate}: ${launchGate(decision.gate, locale)}`,
    `* ${copy.coverageComplete}: ${decision.coverage_complete ? copy.yes : copy.no}`,
    `* ${copy.blockerRuleIds}: ${ruleIds(decision.blocker_rule_ids, locale)}`,
    `* ${copy.reviewRuleIds}: ${ruleIds(decision.review_rule_ids, locale)}`,
    `* ${copy.scoreStatus}: ${scoreStatus(scores.status, locale)}`,
    `* ${copy.overall}: ${scoreValue(scores.overall, locale)}`,
    `* ${copy.scoringPolicy}: ${scores.policy_version}`,
    `* ${copy.eligibleWeight}: ${scores.eligible_weight}`,
    `* ${copy.applicableWeight}: ${scores.applicable_weight}`,
    "",
    `### ${copy.categoryScores}`,
    "",
    ...scores.categories.map(
      (item) =>
        `* ${categoryLabels[locale][item.category]} [${item.category}]: ${scoreValue(item.score, locale)} | ${coverageLabels[locale][item.coverage]} | ${copy.weight}: ${item.weight}`
    ),
    ""
  ].join("\n");
}

function reportSnapshot(result: LocalScanResult) {
  return createReportSnapshot(
    result.scan,
    result.scan.completed_at ?? result.scan.created_at,
    {
      locale: result.locale,
      rulePackVersion: result.scan.rule_pack_version,
      scoringPolicyVersion: result.scan.scoring_policy_version
    }
  );
}

export function renderLocalScanJsonLines(
  result: LocalScanResult
): readonly string[] {
  return [
    ...result.engines.map((engine) =>
      JSON.stringify({
        type: "engine",
        engine: engine.engine,
        coverage: engine.coverage,
        ...(engine.coverageReason
          ? { coverage_reason: engine.coverageReason }
          : {}),
        finding_count: engine.findings.length
      })
    ),
    ...result.scan.findings.map((finding) =>
      JSON.stringify({ type: "finding", finding })
    ),
    JSON.stringify({
      type: "summary",
      scan_id: result.scan.id,
      profile: result.scan.profile,
      target: result.scan.target,
      locale: result.locale,
      state: result.scan.state,
      launch_gate: result.scan.launch_gate,
      launch_gate_decision: result.scan.launch_gate_decision,
      rule_pack_version: result.scan.rule_pack_version,
      scoring_policy_version: result.scan.scoring_policy_version,
      scores: result.scan.scores,
      coverage: result.scan.coverage,
      required_coverage_missing: result.requiredCoverageMissing
    })
  ];
}

export function renderLocalScan(
  result: LocalScanResult,
  format: OutputFormat
): string {
  switch (format) {
    case "human":
      return human(result);
    case "json":
      return json(result);
    case "markdown":
      return `${renderReportMarkdown(reportSnapshot(result)).trimEnd()}\n\n${markdownAssessment(result)}`;
    case "sarif":
      return renderReportSarif(reportSnapshot(result));
    case "jsonl":
      return `${renderLocalScanJsonLines(result).join("\n")}\n`;
  }
}
