import {
  completeScanSchema,
  reportScanV1Schema,
  reportSnapshotV2Schema,
  type CompleteScan,
  type FindingInsight,
  type FindingApi,
  type Locale,
  type ReportFindingEnrichment,
  type ReportSnapshot,
  type ReportSnapshotV2
} from "@vybentis/contracts";
import {
  buildDeterministicFindingInsights,
  type FindingInsightProvider
} from "./finding-insights.js";
import {
  localizeCoverageReason,
  localizeReportScopeEntry,
  reportCategoryLabel,
  reportCheckScopeLabel,
  reportConfidenceLabel,
  reportCoverageLabel,
  reportEvidenceKindLabel,
  reportScanStateLabel,
  reportSeverityLabel
} from "./localization.js";

export type { ReportCategoryScore, ReportSnapshot } from "@vybentis/contracts";
export type { FindingInsightProvider } from "./finding-insights.js";
export {
  buildDeterministicFindingInsights,
  buildDeterministicVerification,
  buildSafeEvidenceAnchors,
  buildSafeAgentPrompt,
  FINDING_INSIGHT_SCHEMA_VERSION,
  sanitizeReportEnrichmentText
} from "./finding-insights.js";
export {
  reportRuleMetadataRegistryStatus,
  validateReportRuleMetadataCatalog
} from "./rule-metadata-archive.js";

export function createReportSnapshot(
  scanInput: CompleteScan,
  generatedAt = new Date().toISOString(),
  context: Readonly<{
    locale?: Locale;
    rulePackVersion?: string;
    scoringPolicyVersion?: string;
    findingEnrichments?: readonly ReportFindingEnrichment[];
    enrichmentModel?: string;
    /** Language model provider that produced the enrichments. Defaults to mistral. */
    enrichmentProvider?: FindingInsightProvider;
  }> = {}
): ReportSnapshotV2 {
  const scan = completeScanSchema.parse(scanInput);
  if (scan.scores === null || scan.scores.status === "unavailable") {
    throw new Error("scan_scores_unavailable");
  }
  if (
    context.rulePackVersion !== undefined &&
    context.rulePackVersion !== scan.rule_pack_version
  ) {
    throw new Error("report_rule_pack_version_mismatch");
  }
  if (
    context.scoringPolicyVersion !== undefined &&
    context.scoringPolicyVersion !== scan.scoring_policy_version
  ) {
    throw new Error("report_scoring_policy_version_mismatch");
  }
  const locale = context.locale ?? "en";
  const reportScan = reportScanV1Schema.parse({
    id: scan.id,
    project_id: scan.project_id,
    entitlement_id: scan.entitlement_id,
    profile: scan.profile,
    target: scan.target,
    ...(scan.repository === undefined ? {} : { repository: scan.repository }),
    state: scan.state,
    launch_gate: scan.launch_gate,
    coverage: scan.coverage,
    checks: scan.checks,
    findings: scan.findings,
    is_rescan: scan.is_rescan,
    created_at: scan.created_at,
    completed_at: scan.completed_at
  });
  return reportSnapshotV2Schema.parse({
    schema_version: "2",
    generated_at: generatedAt,
    locale,
    rule_pack_version: scan.rule_pack_version,
    scan: reportScan,
    scores: scan.scores,
    finding_insights: buildDeterministicFindingInsights(
      scan.findings,
      locale,
      context.findingEnrichments,
      context.enrichmentModel,
      context.enrichmentProvider
    ),
    scope: {
      observed: scan.coverage
        .filter((item) => item.state === "completed")
        .map((item) => item.category),
      inferred: [],
      not_tested: scan.coverage
        .filter((item) =>
          ["blocked", "incomplete", "not_tested"].includes(item.state)
        )
        .map((item) => `${item.category}: ${item.reason ?? item.state}`),
      not_applicable: scan.coverage
        .filter((item) => item.state === "not_applicable")
        .map((item) => `${item.category}: ${item.reason ?? item.state}`)
    },
    limitations: [
      ...(locale === "de"
        ? [
            "Die Ergebnisse beziehen sich auf die im dokumentierten Prüfumfang beobachtete Evidenz.",
            "Dieser Bericht ist weder ein Penetrationstest noch ein rechtliches Compliance Zertifikat oder eine Sicherheitsgarantie.",
            "Fehlender Zugriff wird als nicht geprüft und niemals als bestanden ausgewiesen."
          ]
        : [
            "Results reflect evidence observed within the documented scan scope.",
            "The report is not a penetration test, legal compliance certificate, or guarantee of security.",
            "Missing access is reported as not tested and never as a pass."
          ]),
      ...(scan.repository
        ? [
            locale === "de"
              ? `Die Repository Prüfungen umfassten ausschließlich den aufgelösten Commit Snapshot ${scan.repository.commit_sha}. Der Git Verlauf wurde nicht geprüft.`
              : `Repository checks covered only the resolved commit snapshot ${scan.repository.commit_sha}. Git history was not tested.`
          ]
        : [])
    ]
  });
}

const reportCopy = {
  en: {
    title: "Vybentis Complete Scan",
    target: "Target",
    gate: "Launch gate",
    scanState: "Scan state",
    score: "Readiness score",
    generated: "Generated",
    repository: "Repository",
    requestedRef: "Requested ref",
    resolvedCommit: "Resolved commit",
    rulePack: "Rule pack",
    scorePolicy: "Scoring policy",
    scores: "Category scores",
    checks: "Executed checks",
    engine: "Engine",
    checkScope: "Scope",
    checkState: "State",
    checkReason: "Reason",
    scope: "Scope",
    observed: "Observed",
    inferred: "Inferred",
    notTested: "Not tested",
    notApplicable: "Not applicable",
    findings: "Findings",
    noFindings: "No findings in the observed scope.",
    severity: "Severity",
    confidence: "Confidence",
    rule: "Rule",
    description: "Description",
    whyItMatters: "Why it matters",
    plainLanguageSummary: "Plain language summary",
    priorityReason: "Priority context",
    uncertainty: "Uncertainty",
    agentPrompt: "Agent prompt",
    explanationSource: "Explanation source",
    evidence: "Evidence",
    remediation: "Remediation",
    verification: "Verification",
    standards: "Standards",
    limitations: "Limitations",
    notScored: "Not scored"
  },
  de: {
    title: "Vybentis Complete Scan",
    target: "Ziel",
    gate: "Launch Gate",
    scanState: "Scan Status",
    score: "Produktionsreife",
    generated: "Erstellt",
    repository: "Repository",
    requestedRef: "Angeforderte Referenz",
    resolvedCommit: "Aufgelöster Commit",
    rulePack: "Regelpaket",
    scorePolicy: "Bewertungsmodell",
    scores: "Kategoriebewertung",
    checks: "Ausgeführte Prüfungen",
    engine: "Engine",
    checkScope: "Prüfumfang",
    checkState: "Status",
    checkReason: "Grund",
    scope: "Prüfumfang",
    observed: "Beobachtet",
    inferred: "Abgeleitet",
    notTested: "Nicht geprüft",
    notApplicable: "Nicht anwendbar",
    findings: "Befunde",
    noFindings: "Im beobachteten Prüfumfang wurden keine Befunde erfasst.",
    severity: "Schweregrad",
    confidence: "Konfidenz",
    rule: "Regel",
    description: "Beschreibung",
    whyItMatters: "Warum das relevant ist",
    plainLanguageSummary: "Verständliche Zusammenfassung",
    priorityReason: "Prioritätsbegründung",
    uncertainty: "Unsicherheit",
    agentPrompt: "Agent Prompt",
    explanationSource: "Erklärungsquelle",
    evidence: "Evidenz",
    remediation: "Behebung",
    verification: "Verifikation",
    standards: "Standards",
    limitations: "Einschränkungen",
    notScored: "Nicht bewertet"
  }
} as const;

const gateLabels: Record<
  Locale,
  Record<CompleteScan["launch_gate"], string>
> = {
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
};

function escapeMarkdown(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replace(/([\\`*_[\]{}()#+.!|])/g, "\\$1");
}

function reportFindingInsights(
  snapshot: ReportSnapshot
): ReadonlyMap<string, FindingInsight> {
  const insights =
    snapshot.schema_version === "2" ? (snapshot.finding_insights ?? []) : [];
  return new Map(insights.map((insight) => [insight.finding_id, insight]));
}

export function renderReportMarkdown(snapshot: ReportSnapshot): string {
  const copy = reportCopy[snapshot.locale];
  const checks = snapshot.scan.checks ?? [];
  const insights = reportFindingInsights(snapshot);
  const lines = [
    `# ${copy.title}`,
    "",
    `${copy.target}: ${escapeMarkdown(snapshot.scan.target)}`,
    ...(snapshot.scan.repository
      ? [
          `${copy.repository}: ${escapeMarkdown(`${snapshot.scan.repository.owner}/${snapshot.scan.repository.name}`)}`,
          `${copy.requestedRef}: ${escapeMarkdown(snapshot.scan.repository.requested_ref)}`,
          `${copy.resolvedCommit}: ${snapshot.scan.repository.commit_sha}`
        ]
      : []),
    `${copy.gate}: ${gateLabels[snapshot.locale][snapshot.scan.launch_gate]}`,
    `${copy.scanState}: ${reportScanStateLabel(snapshot.scan.state, snapshot.locale)}`,
    `${copy.score}: ${snapshot.scores.overall ?? copy.notScored}`,
    `${copy.generated}: ${snapshot.generated_at}`,
    `${copy.rulePack}: ${snapshot.rule_pack_version}`,
    `${copy.scorePolicy}: ${snapshot.scores.policy_version}`,
    "",
    `## ${copy.scores}`,
    "",
    ...snapshot.scores.categories.map(
      (item) =>
        `* ${reportCategoryLabel(item.category, snapshot.locale)}: ${item.score ?? copy.notScored} (${reportCoverageLabel(item.coverage, snapshot.locale)})`
    ),
    ...(checks.length > 0
      ? [
          "",
          `## ${copy.checks}`,
          "",
          ...checks.map(
            (check) =>
              `* ${copy.engine}: ${escapeMarkdown(`${check.engine.name} ${check.engine.version}`)} | ${copy.checkScope}: ${escapeMarkdown(reportCheckScopeLabel(check.scope, snapshot.locale))} | ${copy.checkState}: ${escapeMarkdown(reportCoverageLabel(check.state, snapshot.locale))}${check.reason ? ` | ${copy.checkReason}: ${escapeMarkdown(localizeCoverageReason(check.reason, snapshot.locale))}` : ""}`
          )
        ]
      : []),
    "",
    `## ${copy.scope}`,
    "",
    ...snapshot.scope.observed.map(
      (item) =>
        `* ${copy.observed}: ${escapeMarkdown(localizeReportScopeEntry(item, snapshot.locale))}`
    ),
    ...snapshot.scope.inferred.map(
      (item) =>
        `* ${copy.inferred}: ${escapeMarkdown(localizeReportScopeEntry(item, snapshot.locale))}`
    ),
    ...snapshot.scope.not_tested.map(
      (item) =>
        `* ${copy.notTested}: ${escapeMarkdown(localizeReportScopeEntry(item, snapshot.locale))}`
    ),
    ...snapshot.scope.not_applicable.map(
      (item) =>
        `* ${copy.notApplicable}: ${escapeMarkdown(localizeReportScopeEntry(item, snapshot.locale))}`
    ),
    "",
    `## ${copy.findings}`,
    ""
  ];
  if (snapshot.scan.findings.length === 0) lines.push(copy.noFindings, "");
  for (const finding of snapshot.scan.findings) {
    const insight = insights.get(finding.id);
    lines.push(
      `### ${escapeMarkdown(finding.title)}`,
      "",
      `${copy.severity}: ${reportSeverityLabel(finding.severity, snapshot.locale)}`,
      `${copy.confidence}: ${reportConfidenceLabel(finding.confidence, snapshot.locale)}`,
      `${copy.rule}: ${finding.rule_id} ${finding.rule_version}`,
      ...(insight
        ? [
            "",
            `#### ${copy.description}`,
            "",
            escapeMarkdown(insight.description),
            "",
            `#### ${copy.whyItMatters}`,
            "",
            escapeMarkdown(insight.why_it_matters),
            ...(insight.plain_language_summary
              ? [
                  "",
                  `#### ${copy.plainLanguageSummary}`,
                  "",
                  escapeMarkdown(insight.plain_language_summary)
                ]
              : []),
            ...(insight.priority_reason
              ? [
                  "",
                  `#### ${copy.priorityReason}`,
                  "",
                  escapeMarkdown(insight.priority_reason)
                ]
              : []),
            ...(insight.uncertainty
              ? [
                  "",
                  `#### ${copy.uncertainty}`,
                  "",
                  escapeMarkdown(insight.uncertainty)
                ]
              : []),
            "",
            `#### ${copy.agentPrompt}`,
            "",
            escapeMarkdown(insight.agent_prompt),
            "",
            `${copy.verification}: ${escapeMarkdown(insight.verification_explanation)}`,
            `${copy.explanationSource}: ${insight.generated_by}${insight.model ? ` (${escapeMarkdown(insight.model)})` : ""}`
          ]
        : []),
      "",
      `#### ${copy.evidence}`,
      "",
      ...finding.evidence.map(
        (evidence) =>
          `* ${escapeMarkdown(reportEvidenceKindLabel(evidence.kind, snapshot.locale))} | ${escapeMarkdown(evidence.asset_identity)} | ${escapeMarkdown(evidence.location ?? evidence.stable_location)}${evidence.excerpt ? ` | ${escapeMarkdown(evidence.excerpt)}` : ""}`
      ),
      "",
      `#### ${copy.remediation}`,
      "",
      escapeMarkdown(finding.remediation.summary),
      "",
      `${copy.verification}:`,
      ...finding.remediation.verification.map(
        (step) => `1. ${escapeMarkdown(step)}`
      ),
      "",
      `${copy.standards}: ${finding.standards.map(escapeMarkdown).join(", ") || "N/A"}`,
      ""
    );
  }
  lines.push(
    `## ${copy.limitations}`,
    "",
    ...snapshot.limitations.map((item) => `* ${escapeMarkdown(item)}`),
    ""
  );
  return lines.join("\n");
}

const repositoryEvidenceKinds = new Set([
  "repository_source",
  "repository_env_assignment",
  "repository_tool_result"
]);

function repositoryPhysicalLocation(evidence: FindingApi["evidence"][number]):
  | Readonly<{
      physicalLocation: Readonly<{
        artifactLocation: Readonly<{ uri: string }>;
        region?: Readonly<{ startLine: number; startColumn?: number }>;
      }>;
    }>
  | undefined {
  if (!repositoryEvidenceKinds.has(evidence.kind) || !evidence.location) {
    return undefined;
  }

  const normalized = evidence.location.replaceAll("\\", "/");
  const match = /^(.*?)(?::(\d+)(?::(\d+))?)?$/.exec(normalized);
  const path = match?.[1] ?? normalized;
  const segments = path.split("/");
  if (
    !path ||
    path.startsWith("/") ||
    /^[a-z][a-z0-9+.-]*:/i.test(path) ||
    path.includes("://") ||
    path.includes("\u0000") ||
    segments.some((segment) => !segment || segment === "." || segment === "..")
  ) {
    return undefined;
  }

  const line = match?.[2] ? Number(match[2]) : undefined;
  const column = match?.[3] ? Number(match[3]) : undefined;
  return {
    physicalLocation: {
      artifactLocation: {
        uri: path
          .split("/")
          .map((segment) => encodeURIComponent(segment))
          .join("/")
      },
      ...(line
        ? {
            region: {
              startLine: line,
              ...(column ? { startColumn: column } : {})
            }
          }
        : {})
    }
  };
}

export function renderReportSarif(snapshot: ReportSnapshot): string {
  const rules = new Map<string, FindingApi>();
  const insights = reportFindingInsights(snapshot);
  for (const finding of snapshot.scan.findings)
    rules.set(finding.rule_id, finding);
  return `${JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          ...(snapshot.scan.repository
            ? {
                versionControlProvenance: [
                  {
                    repositoryUri: `https://github.com/${encodeURIComponent(snapshot.scan.repository.owner)}/${encodeURIComponent(snapshot.scan.repository.name)}`,
                    revisionId: snapshot.scan.repository.commit_sha,
                    properties: {
                      requestedRef: snapshot.scan.repository.requested_ref
                    }
                  }
                ]
              }
            : {}),
          tool: {
            driver: {
              name: "Vybentis",
              version: "0.1.0",
              properties: {
                vybentisReportSchemaVersion: snapshot.schema_version,
                vybentisRulePackVersion: snapshot.rule_pack_version
              },
              rules: [...rules.values()].map((finding) => {
                const insight = insights.get(finding.id);
                return {
                  id: finding.rule_id,
                  name: finding.title,
                  shortDescription: { text: finding.title },
                  fullDescription: {
                    text: insight?.description ?? finding.title
                  },
                  help: {
                    text:
                      insight?.why_it_matters ?? finding.remediation.summary,
                    markdown: insight
                      ? `${insight.why_it_matters}\n\n${insight.verification_explanation}`
                      : finding.remediation.summary
                  },
                  properties: {
                    vybentisCategory: finding.category,
                    vybentisSeverity: finding.severity,
                    vybentisConfidence: finding.confidence,
                    vybentisRuleVersion: finding.rule_version,
                    ...(insight
                      ? {
                          vybentisVerification:
                            insight.verification_explanation,
                          vybentisExplanationSchemaVersion:
                            insight.explanation_schema_version,
                          vybentisGeneratedBy: insight.generated_by,
                          ...(insight.model ? { model: insight.model } : {})
                        }
                      : {})
                  }
                };
              })
            }
          },
          properties: {
            vybentisScanState: snapshot.scan.state,
            vybentisLaunchGate: snapshot.scan.launch_gate,
            vybentisCoverage: snapshot.scan.coverage.map(
              ({ category, state }) => ({ category, state })
            ),
            vybentisLimitations: snapshot.limitations
          },
          results: snapshot.scan.findings.map((finding) => {
            const insight = insights.get(finding.id);
            const locations = finding.evidence.flatMap((evidence) => {
              const location = repositoryPhysicalLocation(evidence);
              return location ? [location] : [];
            });
            const hasRepositoryEvidence = finding.evidence.some((evidence) =>
              repositoryEvidenceKinds.has(evidence.kind)
            );
            return {
              ruleId: finding.rule_id,
              level:
                finding.severity === "critical" || finding.severity === "high"
                  ? "error"
                  : finding.severity === "medium"
                    ? "warning"
                    : "note",
              message: { text: finding.title },
              ...(locations.length > 0 ? { locations } : {}),
              properties: {
                vybentisCategory: finding.category,
                vybentisSeverity: finding.severity,
                vybentisConfidence: finding.confidence,
                vybentisRuleVersion: finding.rule_version,
                vybentisEvidenceScope: hasRepositoryEvidence
                  ? "repository"
                  : "public_url",
                ...(insight
                  ? {
                      vybentisFindingInsight: {
                        description: insight.description,
                        whyItMatters: insight.why_it_matters,
                        agentPrompt: insight.agent_prompt,
                        verification: insight.verification_explanation,
                        generatedBy: insight.generated_by,
                        ...(insight.plain_language_summary
                          ? {
                              plainLanguageSummary:
                                insight.plain_language_summary
                            }
                          : {}),
                        ...(insight.priority_reason
                          ? { priorityReason: insight.priority_reason }
                          : {}),
                        ...(insight.uncertainty
                          ? { uncertainty: insight.uncertainty }
                          : {})
                      }
                    }
                  : {})
              }
            };
          })
        }
      ]
    },
    null,
    2
  )}\n`;
}
