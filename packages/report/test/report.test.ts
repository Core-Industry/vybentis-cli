import type { CompleteScan } from "@vybentis/contracts";
import { allRuleMetadata } from "@vybentis/rules";
import { describe, expect, it } from "vitest";

import {
  createReportSnapshot,
  buildSafeEvidenceAnchors,
  reportRuleMetadataRegistryStatus,
  renderReportMarkdown,
  renderReportSarif,
  validateReportRuleMetadataCatalog
} from "../src/index.js";
import { localizeCoverageReason } from "../src/localization.js";

const scan: CompleteScan = {
  id: "018f47a0-7b8b-7ae1-9f30-111111111111",
  project_id: "018f47a0-7b8b-7ae1-9f30-222222222222",
  entitlement_id: "018f47a0-7b8b-7ae1-9f30-333333333333",
  profile: "complete",
  target: "https://example.com/",
  state: "partial",
  launch_gate: "review",
  launch_gate_decision: {
    gate: "review",
    blocker_rule_ids: [],
    review_rule_ids: ["SEC_STATIC_001"],
    coverage_complete: false
  },
  coverage: [
    { category: "security", state: "completed" },
    {
      category: "privacy",
      state: "not_tested",
      reason: "No repository connected."
    },
    {
      category: "reliability",
      state: "not_applicable",
      reason: "No repository connected."
    },
    { category: "seo", state: "completed" },
    { category: "ai_readiness", state: "completed" },
    { category: "accessibility", state: "completed" },
    { category: "performance", state: "completed" },
    {
      category: "code_quality",
      state: "not_applicable",
      reason: "No repository connected."
    }
  ],
  checks: [
    {
      engine: { name: "vybentis_http", version: "1.0.0" },
      scope: "public_url",
      state: "completed",
      categories: ["security", "seo"],
      rule_ids: ["SEC_STATIC_001"],
      verifier_version: "1.0.0"
    },
    {
      engine: { name: "vybentis_repository", version: "1.0.0" },
      scope: "repository",
      state: "not_tested",
      categories: ["privacy"],
      rule_ids: [],
      verifier_version: "1.0.0",
      reason: "No repository connected."
    },
    {
      engine: { name: "vybentis_browser", version: "1.0.0" },
      scope: "public_url",
      state: "incomplete",
      categories: ["performance"],
      rule_ids: ["PERF_CWV_001"],
      verifier_version: "1.0.0",
      reason: "The bounded browser audit did not complete."
    }
  ],
  findings: [
    {
      id: "018f47a0-7b8b-7ae1-9f30-444444444444",
      fingerprint: `sha256:${"a".repeat(64)}`,
      scan_id: "018f47a0-7b8b-7ae1-9f30-111111111111",
      project_id: "018f47a0-7b8b-7ae1-9f30-222222222222",
      rule_id: "SEC_STATIC_001",
      rule_version: "1.0.0",
      engine: { name: "http", version: "1.0.0" },
      category: "security",
      severity: "medium",
      confidence: "confirmed",
      state: "open",
      title: "Synthetic finding title",
      evidence: [
        {
          kind: "header",
          asset_identity: "https://example.com/",
          stable_location: "response.headers.strict-transport-security",
          observed_at: "2026-08-23T20:00:00.000Z"
        }
      ],
      remediation: {
        summary: "Synthetic remediation.",
        verification: ["Synthetic verification step."]
      },
      standards: ["OWASP"],
      first_seen_at: "2026-08-23T20:00:00.000Z",
      last_seen_at: "2026-08-23T20:00:00.000Z"
    }
  ],
  rule_pack_version: "1.0.0",
  scoring_policy_version: "2.0.0",
  scores: {
    policy_version: "2.0.0",
    status: "partial",
    overall: null,
    eligible_weight: 77.5,
    applicable_weight: 82.5,
    categories: [
      {
        category: "security",
        coverage: "completed",
        weight: 35,
        score: 75
      },
      {
        category: "privacy",
        coverage: "not_tested",
        weight: 5,
        score: null
      },
      {
        category: "reliability",
        coverage: "not_applicable",
        weight: 7.5,
        score: null
      },
      { category: "seo", coverage: "completed", weight: 15, score: 100 },
      {
        category: "ai_readiness",
        coverage: "completed",
        weight: 10,
        score: 100
      },
      {
        category: "accessibility",
        coverage: "completed",
        weight: 10,
        score: 100
      },
      {
        category: "performance",
        coverage: "completed",
        weight: 7.5,
        score: 100
      },
      {
        category: "code_quality",
        coverage: "not_applicable",
        weight: 10,
        score: null
      }
    ]
  },
  is_rescan: false,
  created_at: "2026-08-23T19:59:00.000Z",
  completed_at: "2026-08-23T20:00:00.000Z"
};

const scanWithRepository: CompleteScan = {
  ...scan,
  repository: {
    provider: "github",
    owner: "Core-Industry",
    name: "vybentis.dev",
    requested_ref: "release/1.0",
    commit_sha: "0123456789abcdef0123456789abcdef01234567"
  }
};

describe("report renderers", () => {
  it("records which language model provider enriched a finding insight", () => {
    const enrichment = {
      finding_id: scan.findings[0]!.id,
      plain_language_summary: "Rotate the key first."
    };
    const sources = (["mistral", "qwen"] as const).map(
      (provider) =>
        createReportSnapshot(scan, "2026-08-23T20:00:01.000Z", {
          findingEnrichments: [enrichment],
          enrichmentModel:
            provider === "qwen" ? "qwen3.8-max" : "mistral-small-2603",
          enrichmentProvider: provider
        }).finding_insights?.[0]?.generated_by
    );
    expect(sources).toEqual([
      "deterministic_with_mistral",
      "deterministic_with_qwen"
    ]);
    expect(
      createReportSnapshot(scan, "2026-08-23T20:00:01.000Z", {
        findingEnrichments: [enrichment],
        enrichmentModel: "mistral-small-2603"
      }).finding_insights?.[0]?.generated_by
    ).toBe("deterministic_with_mistral");
  });

  it("localizes the URL-only repository coverage limitation", () => {
    expect(
      localizeCoverageReason(
        "No repository was connected, so repository-backed code scope was not tested.",
        "de"
      )
    ).toBe(
      "Es wurde kein Repository verbunden. Der repositorygestützte Codeumfang wurde deshalb nicht geprüft."
    );
  });

  it.each([
    ["Gitleaks is not installed.", "Gitleaks ist nicht installiert."],
    [
      "Gitleaks 7.0.0 is installed, but version 8.30.0 is required. It was not run.",
      "Gitleaks 7.0.0 ist installiert, erforderlich ist aber Version 8.30.0. Es wurde nicht ausgeführt."
    ],
    [
      "Opengrep did not report a recognizable version. It was not run.",
      "Opengrep hat keine erkennbare Version gemeldet. Es wurde nicht ausgeführt."
    ],
    [
      "OSV Scanner did not report its version in time. It was not run.",
      "OSV Scanner hat seine Version nicht rechtzeitig gemeldet. Es wurde nicht ausgeführt."
    ],
    [
      "OSV Scanner found no supported dependency packages. Dependency coverage is incomplete.",
      "OSV Scanner hat keine unterstützten Abhängigkeitspakete gefunden. Die Abhängigkeitsprüfung ist unvollständig."
    ],
    [
      "OSV Scanner reported a tool error. Dependency coverage is incomplete.",
      "OSV Scanner hat einen Werkzeugfehler gemeldet. Die Abhängigkeitsprüfung ist unvollständig."
    ],
    [
      "OSV Scanner reported a general tool error (exit code 127). Dependency coverage is incomplete.",
      "OSV Scanner hat einen allgemeinen Werkzeugfehler (Exitcode 127) gemeldet. Die Abhängigkeitsprüfung ist unvollständig."
    ],
    [
      "OSV Scanner exceeded the isolated time limit. Dependency coverage is incomplete.",
      "OSV Scanner hat das isolierte Zeitlimit überschritten. Die Abhängigkeitsprüfung ist unvollständig."
    ],
    [
      "OSV Scanner exceeded the output limit. Dependency coverage is incomplete.",
      "OSV Scanner hat das Ausgabelimit überschritten. Die Abhängigkeitsprüfung ist unvollständig."
    ]
  ])("localizes scanner coverage reason %s", (reason, expected) => {
    expect(localizeCoverageReason(reason, "de")).toBe(expected);
    expect(localizeCoverageReason(reason, "en")).toBe(reason);
  });

  it("pins every active rule metadata identity to a golden digest", () => {
    expect(() =>
      validateReportRuleMetadataCatalog(allRuleMetadata)
    ).not.toThrow();
    expect(reportRuleMetadataRegistryStatus).toEqual({
      active: allRuleMetadata.length,
      golden: allRuleMetadata.length,
      archived: 1,
      resolved: allRuleMetadata.length + 1
    });

    const changed = allRuleMetadata.map((metadata, index) =>
      index === 0
        ? {
            ...metadata,
            description: {
              ...metadata.description,
              en: `${metadata.description.en} Drifted without a version bump.`
            }
          }
        : metadata
    );
    expect(() => validateReportRuleMetadataCatalog(changed)).toThrow(
      "active_report_rule_metadata_digest_mismatch"
    );
    expect(() =>
      validateReportRuleMetadataCatalog(allRuleMetadata.slice(1))
    ).toThrow("active_report_rule_metadata_golden_set_mismatch");
  });

  it("consumes persisted partial scores without inventing an overall", () => {
    const report = createReportSnapshot(scan, "2026-08-23T20:00:01.000Z");
    expect(report.schema_version).toBe("2");
    expect(report.scores.overall).toBeNull();
    expect(report.scores.categories[0]?.score).toBe(75);
    expect(report.scan.checks).toEqual(scan.checks);
    expect(report.finding_insights).toHaveLength(scan.findings.length);
    expect(report.scope.not_tested).toEqual([
      "privacy: No repository connected."
    ]);
    expect(report.scope.not_applicable).toEqual([
      "reliability: No repository connected.",
      "code_quality: No repository connected."
    ]);
  });

  it("binds every new finding insight to the exact active rule version", () => {
    const metadata = allRuleMetadata.find(
      (rule) => rule.id === "SEC_STATIC_001" && rule.version === "1.0.0"
    );
    expect(metadata).toBeDefined();

    for (const locale of ["en", "de"] as const) {
      const report = createReportSnapshot(scan, "2026-08-23T20:00:01.000Z", {
        locale
      });
      expect(report.finding_insights).toEqual([
        expect.objectContaining({
          finding_id: scan.findings[0]!.id,
          rule_id: metadata!.id,
          rule_version: metadata!.version,
          locale,
          description: metadata!.description[locale],
          why_it_matters: metadata!.impact[locale],
          generated_by: "deterministic",
          explanation_schema_version: "1.0.0"
        })
      ]);
      expect(report.finding_insights?.[0]?.agent_prompt).toContain(
        metadata!.remediation[locale]
      );
      expect(report.finding_insights?.[0]?.verification_explanation).toContain(
        metadata!.verification[0]![locale]
      );
    }
  });

  it("resolves a current rule vector independently from the versioned archive", () => {
    const metadata = allRuleMetadata.find(
      (rule) => rule.id === "SEC_RLS_003" && rule.version === "1.0.0"
    )!;
    const currentFinding = {
      ...scan.findings[0]!,
      rule_id: metadata.id,
      rule_version: metadata.version,
      title: metadata.title.en,
      evidence: [
        {
          ...scan.findings[0]!.evidence[0]!,
          stable_location: "response.headers.content-security-policy"
        }
      ],
      remediation: {
        summary: metadata.remediation.en,
        verification: metadata.verification.map((step) => step.en)
      }
    };
    const report = createReportSnapshot(
      {
        ...scan,
        launch_gate_decision: {
          ...scan.launch_gate_decision,
          review_rule_ids: [metadata.id]
        },
        findings: [currentFinding]
      },
      "2026-08-23T20:00:01.000Z"
    );

    expect(report.finding_insights?.[0]).toMatchObject({
      rule_id: metadata.id,
      rule_version: metadata.version,
      description: metadata.description.en,
      why_it_matters: metadata.impact.en
    });
  });

  it("fails closed when the exact active rule version is unavailable", () => {
    expect(() =>
      createReportSnapshot(
        {
          ...scan,
          findings: [
            {
              ...scan.findings[0]!,
              rule_version: "9.9.9"
            }
          ]
        },
        "2026-08-23T20:00:01.000Z"
      )
    ).toThrow("report_rule_metadata_missing:SEC_STATIC_001@9.9.9");
  });

  it("uses only fail closed evidence anchors in prompts", () => {
    const queryToken = `whsec_${"A".repeat(40)}`;
    const opaquePathCredential = `opaque_${"Z".repeat(36)}`;
    const finding = scan.findings[0]!;
    const withHostileLocations = {
      ...finding,
      evidence: [
        {
          ...finding.evidence[0]!,
          kind: "http_header",
          location: `https://example.com/account?token=${queryToken}`,
          stable_location: "https://example.com/account"
        },
        {
          ...finding.evidence[0]!,
          kind: "repository_source",
          location: `src/${opaquePathCredential}/config.ts:4`,
          stable_location: `src/${opaquePathCredential}/config.ts:4`
        },
        {
          ...finding.evidence[0]!,
          kind: "repository_source",
          location: ".env.production:3",
          stable_location: ".env.production:3"
        }
      ]
    };
    const anchors = buildSafeEvidenceAnchors(withHostileLocations);
    const insight = createReportSnapshot(
      { ...scan, findings: [withHostileLocations] },
      "2026-08-23T20:00:01.000Z"
    ).finding_insights?.[0];

    expect(anchors).toEqual([
      {
        kind: "http_header",
        safe_location: "https://example.com/account"
      },
      { kind: "repository_source", safe_location: ".env.production:3" }
    ]);
    expect(insight?.agent_prompt).toContain("https://example.com/account");
    expect(insight?.agent_prompt).toContain(".env.production:3");
    expect(insight?.agent_prompt).not.toContain(queryToken);
    expect(insight?.agent_prompt).not.toContain(opaquePathCredential);
  });

  it("renders completed, not tested and incomplete checks in Markdown", () => {
    const report = createReportSnapshot(scan, "2026-08-23T20:00:01.000Z");
    const markdown = renderReportMarkdown(report);
    const sarif = renderReportSarif(report);

    expect(markdown).toContain("## Executed checks");
    expect(markdown).toContain("Scan state: Partial");
    expect(markdown).toContain("Scope: Public URL");
    expect(markdown).toContain("State: Not tested");
    expect(markdown).toContain("Reason: No repository connected\\.");
    const parsedSarif = JSON.parse(sarif) as {
      runs: Array<{
        properties: {
          vybentisScanState: string;
          vybentisLaunchGate: string;
          vybentisCoverage: Array<{ category: string; state: string }>;
        };
      }>;
    };
    expect(parsedSarif.runs[0]?.properties).toMatchObject({
      vybentisScanState: "partial",
      vybentisLaunchGate: "review"
    });
    expect(parsedSarif.runs[0]?.properties.vybentisCoverage).toContainEqual({
      category: "privacy",
      state: "not_tested"
    });
    expect(sarif).toContain("vybentisLimitations");
    expect(sarif).not.toContain('"overall"');
  });

  it("renders the exact immutable repository revision", () => {
    const report = createReportSnapshot(
      scanWithRepository,
      "2026-08-23T20:00:01.000Z"
    );
    const markdown = renderReportMarkdown(report);
    const sarif = JSON.parse(renderReportSarif(report)) as {
      runs: Array<{
        versionControlProvenance?: Array<{
          repositoryUri: string;
          revisionId: string;
          branch?: string;
          properties: { requestedRef: string };
        }>;
      }>;
    };

    expect(markdown).toContain("Repository: Core-Industry/vybentis\\.dev");
    expect(markdown).toContain("Requested ref: release/1\\.0");
    expect(markdown).toContain(
      "Resolved commit: 0123456789abcdef0123456789abcdef01234567"
    );
    expect(sarif.runs[0]?.versionControlProvenance).toEqual([
      {
        repositoryUri: "https://github.com/Core-Industry/vybentis.dev",
        revisionId: "0123456789abcdef0123456789abcdef01234567",
        properties: { requestedRef: "release/1.0" }
      }
    ]);
    expect(sarif.runs[0]?.versionControlProvenance?.[0]).not.toHaveProperty(
      "branch"
    );
  });

  it("states the immutable commit snapshot and untested Git history in every renderer", () => {
    const commit = scanWithRepository.repository!.commit_sha;
    for (const locale of ["en", "de"] as const) {
      const report = createReportSnapshot(
        scanWithRepository,
        "2026-08-23T20:00:01.000Z",
        { locale }
      );
      const limitation =
        locale === "de"
          ? `Die Repository Prüfungen umfassten ausschließlich den aufgelösten Commit Snapshot ${commit}. Der Git Verlauf wurde nicht geprüft.`
          : `Repository checks covered only the resolved commit snapshot ${commit}. Git history was not tested.`;
      const markdown = renderReportMarkdown(report);
      const sarif = JSON.parse(renderReportSarif(report)) as {
        runs: Array<{
          properties: { vybentisLimitations: string[] };
        }>;
      };

      expect(report.limitations).toContain(limitation);
      expect(markdown).toContain(
        locale === "de"
          ? "Der Git Verlauf wurde nicht geprüft\\."
          : "Git history was not tested\\."
      );
      expect(sarif.runs[0]?.properties.vybentisLimitations).toContain(
        limitation
      );
      expect(
        report.scan.coverage.find(({ category }) => category === "security")
      ).toMatchObject({ state: "completed" });
    }
  });

  it("separates SARIF artifact paths from line and column regions", () => {
    const withLocation: CompleteScan = {
      ...scan,
      findings: [
        {
          ...scan.findings[0]!,
          evidence: [
            {
              ...scan.findings[0]!.evidence[0]!,
              kind: "repository_source",
              asset_identity: "src/config.ts",
              location: "src/config.ts:9:4"
            }
          ]
        }
      ]
    };
    const sarif = JSON.parse(
      renderReportSarif(
        createReportSnapshot(withLocation, "2026-08-23T20:00:01.000Z")
      )
    ) as {
      runs: Array<{
        results: Array<{
          locations: Array<{
            physicalLocation: {
              artifactLocation: { uri: string };
              region: { startLine: number; startColumn: number };
            };
          }>;
        }>;
      }>;
    };
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation).toEqual({
      artifactLocation: { uri: "src/config.ts" },
      region: { startLine: 9, startColumn: 4 }
    });
  });

  it("never exports browser or public URL evidence as a SARIF artifact URI", () => {
    const browserFinding: CompleteScan = {
      ...scan,
      findings: [
        {
          ...scan.findings[0]!,
          evidence: [
            {
              ...scan.findings[0]!.evidence[0]!,
              kind: "passive_api_surface",
              location: "POST https://example.com/api/checkout"
            },
            {
              ...scan.findings[0]!.evidence[0]!,
              kind: "axe_summary",
              location: "https://example.com/ :: main > button"
            }
          ]
        }
      ]
    };
    const sarif = JSON.parse(
      renderReportSarif(
        createReportSnapshot(browserFinding, "2026-08-23T20:00:01.000Z")
      )
    ) as {
      runs: Array<{
        results: Array<{
          locations?: unknown[];
          properties: { vybentisEvidenceScope: string };
        }>;
      }>;
    };

    expect(sarif.runs[0]?.results[0]?.locations).toBeUndefined();
    expect(sarif.runs[0]?.results[0]?.properties).toMatchObject({
      vybentisEvidenceScope: "public_url"
    });
    expect(JSON.stringify(sarif)).not.toContain(
      '"uri":"POST https://example.com/api/checkout"'
    );
    expect(JSON.stringify(sarif)).not.toContain(
      '"uri":"https://example.com/ :: main > button"'
    );
  });

  it("renders immutable and optional language insight fields in every format for EN and DE", () => {
    const metadata = allRuleMetadata.find(
      (rule) => rule.id === "SEC_STATIC_001" && rule.version === "1.0.0"
    )!;
    for (const locale of ["en", "de"] as const) {
      const plainLanguageSummary =
        locale === "de"
          ? "Verständliche Testzusammenfassung"
          : "Plain language test summary";
      const priorityReason =
        locale === "de" ? "Priorität im Test" : "Test priority context";
      const uncertainty =
        locale === "de" ? "Unsicherheit im Test" : "Test uncertainty";
      const report = createReportSnapshot(scan, "2026-08-23T20:00:01.000Z", {
        locale,
        findingEnrichments: [
          {
            finding_id: scan.findings[0]!.id,
            plain_language_summary: plainLanguageSummary,
            priority_reason: priorityReason,
            uncertainty
          }
        ],
        enrichmentModel: "mistral-small-2603"
      });
      const insight = report.finding_insights?.[0];
      if (!insight) throw new Error("test_finding_insight_missing");
      const markdown = renderReportMarkdown(report);
      const sarif = renderReportSarif(report);
      const parsedSarif = JSON.parse(sarif) as {
        runs: Array<{
          results: Array<{
            properties: {
              vybentisFindingInsight: {
                agentPrompt: string;
                verification: string;
              };
            };
          }>;
        }>;
      };

      expect(insight).toMatchObject({
        description: metadata.description[locale],
        why_it_matters: metadata.impact[locale],
        plain_language_summary: plainLanguageSummary,
        priority_reason: priorityReason,
        uncertainty,
        generated_by: "deterministic_with_mistral",
        model: "mistral-small-2603"
      });
      for (const output of [sarif]) {
        expect(output).toContain(metadata.description[locale]);
        expect(output).toContain(metadata.impact[locale]);
        expect(output).toContain(plainLanguageSummary);
        expect(output).toContain(priorityReason);
        expect(output).toContain(uncertainty);
      }
      expect(
        parsedSarif.runs[0]?.results[0]?.properties.vybentisFindingInsight
      ).toMatchObject({
        agentPrompt: insight.agent_prompt,
        verification: insight.verification_explanation
      });
      expect(markdown).toContain(
        locale === "de" ? "#### Beschreibung" : "#### Description"
      );
      expect(markdown).toContain(
        locale === "de" ? "#### Warum das relevant ist" : "#### Why it matters"
      );
      expect(markdown).toContain(plainLanguageSummary);
    }
  });

  it("never lets optional language overwrite deterministic finding truth", () => {
    const report = createReportSnapshot(scan, "2026-08-23T20:00:01.000Z", {
      findingEnrichments: [
        {
          finding_id: scan.findings[0]!.id,
          plain_language_summary: "A short explanation only.",
          priority_reason: "A short priority reason only.",
          uncertainty: "A short uncertainty note only."
        }
      ],
      enrichmentModel: "mistral-small-2603"
    });

    expect(report.scan.findings).toEqual(scan.findings);
    expect(report.scan.launch_gate).toBe(scan.launch_gate);
    expect(report.scores).toEqual(scan.scores);
    expect(report.finding_insights?.[0]).not.toHaveProperty("severity");
    expect(report.finding_insights?.[0]).not.toHaveProperty("evidence");
    expect(report.finding_insights?.[0]).not.toHaveProperty("remediation");
  });

  it("renders Markdown and SARIF without losing the rule ID", () => {
    const report = createReportSnapshot(scan, "2026-08-23T20:00:01.000Z");
    for (const output of [
      renderReportMarkdown(report),
      renderReportSarif(report)
    ]) {
      expect(output).toContain("SEC_STATIC_001");
    }
  });

  it("renders complete German Markdown from the stored locale", () => {
    const report = createReportSnapshot(
      { ...scan, rule_pack_version: "1.2.3" },
      "2026-08-23T20:00:01.000Z",
      {
        locale: "de",
        rulePackVersion: "1.2.3"
      }
    );
    const markdown = renderReportMarkdown(report);

    expect(markdown).toContain("## Prüfumfang");
    expect(markdown).toContain("Scan Status: Teilweise");
    expect(markdown).toContain("#### Evidenz");
    expect(markdown).toContain("Regelpaket: 1.2.3");
    expect(markdown).toContain(
      "Datenschutz und Vertrauen: Kein Repository verbunden\\."
    );
    expect(markdown).toContain("Schweregrad: Mittel");
    expect(markdown).toContain("Konfidenz: Bestätigt");
    expect(markdown).toContain("HTTP Header");
    expect(markdown).not.toContain("(not_tested)");
    expect(markdown).not.toContain("No repository connected.");
    expect(markdown).not.toContain("## Scope");
  });

  it("localizes repository provenance labels in German", () => {
    const report = createReportSnapshot(
      scanWithRepository,
      "2026-08-23T20:00:01.000Z",
      { locale: "de" }
    );

    expect(renderReportMarkdown(report)).toContain(
      "Angeforderte Referenz: release/1\\.0"
    );
    expect(renderReportMarkdown(report)).toContain("Aufgelöster Commit");
  });
});
