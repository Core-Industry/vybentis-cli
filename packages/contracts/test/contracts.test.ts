import { describe, expect, it } from "vitest";

import {
  checkExecutionApiSchema,
  completeScanSchema,
  findingInsightSchema,
  findingSchema,
  reportFindingEnrichmentSchema,
  reportSnapshotV2Schema,
  repositoryProvenanceApiSchema,
  ruleIdSchema,
  ruleMetadataSchema,
  sanitizeCheckExecutionReason
} from "../src/index.js";

describe("contract strictness", () => {
  it("accepts the stable rule identifier convention", () => {
    expect(ruleIdSchema.parse("SEC_SECRET_019")).toBe("SEC_SECRET_019");
    expect(() => ruleIdSchema.parse("secret-19")).toThrow();
  });

  it("rejects unversioned rule metadata", () => {
    expect(() =>
      ruleMetadataSchema.parse({
        id: "SEC_SECRET_019"
      })
    ).toThrow();
  });

  it("requires nonblank English and German impact metadata", () => {
    const metadata = {
      id: "SEC_SECRET_019",
      version: "1.0.0",
      category: "security",
      severity: "critical",
      defaultConfidence: "confirmed",
      scopes: ["repository"],
      title: {
        en: "Public server credential",
        de: "Öffentlicher Serverzugang"
      },
      description: {
        en: "A server credential uses a public client prefix.",
        de: "Ein Serverzugang verwendet einen öffentlichen Client Präfix."
      },
      remediation: {
        en: "Move the credential behind a server boundary.",
        de: "Verschieben Sie den Zugang hinter eine Servergrenze."
      },
      verification: [
        {
          en: "Rescan the repository.",
          de: "Prüfen Sie das Repository erneut."
        }
      ],
      standards: ["CWE-798"],
      evidenceKinds: ["repository_source"]
    };

    expect(ruleMetadataSchema.safeParse(metadata).success).toBe(false);
    expect(
      ruleMetadataSchema.safeParse({
        ...metadata,
        impact: {
          en: "Exposed client code can disclose the credential.",
          de: "Ausgelieferter Clientcode kann den Zugang offenlegen."
        }
      }).success
    ).toBe(true);
    expect(
      ruleMetadataSchema.safeParse({
        ...metadata,
        impact: { en: " ", de: "Auswirkung" }
      }).success
    ).toBe(false);
  });

  it("rejects unknown finding properties", () => {
    const result = findingSchema.safeParse({ unexpected: true });
    expect(result.success).toBe(false);
  });

  it("allows only bounded optional language in a finding enrichment", () => {
    const findingId = "018f47a0-7b8b-7ae1-9f30-000000000001";
    expect(
      reportFindingEnrichmentSchema.safeParse({
        finding_id: findingId,
        plain_language_summary: "A bounded explanation."
      }).success
    ).toBe(true);
    expect(
      reportFindingEnrichmentSchema.safeParse({
        finding_id: findingId,
        plain_language_summary: "A bounded explanation.",
        severity: "low"
      }).success
    ).toBe(false);
    expect(
      reportFindingEnrichmentSchema.safeParse({ finding_id: findingId }).success
    ).toBe(false);
    expect(
      reportFindingEnrichmentSchema.safeParse({
        finding_id: findingId,
        plain_language_summary: "First line\nSecond line"
      }).success
    ).toBe(false);
  });

  it("enforces deterministic and Mistral finding insight provenance", () => {
    const base = {
      finding_id: "018f47a0-7b8b-7ae1-9f30-000000000001",
      rule_id: "SEC_SECRET_007",
      rule_version: "1.0.0",
      locale: "en",
      description: "A deterministic description.",
      why_it_matters: "A deterministic impact statement.",
      agent_prompt: "A deterministic bounded agent prompt.",
      verification_explanation: "1. Run the matching verifier.",
      explanation_schema_version: "1.0.0"
    };

    expect(
      findingInsightSchema.safeParse({
        ...base,
        generated_by: "deterministic"
      }).success
    ).toBe(true);
    expect(
      findingInsightSchema.safeParse({
        ...base,
        generated_by: "deterministic",
        uncertainty: "Model supplied text is forbidden here."
      }).success
    ).toBe(false);
    expect(
      findingInsightSchema.safeParse({
        ...base,
        generated_by: "deterministic_with_mistral",
        plain_language_summary: "A short optional explanation.",
        model: "mistral-small-2603"
      }).success
    ).toBe(true);
    expect(
      findingInsightSchema.safeParse({
        ...base,
        generated_by: "deterministic_with_mistral",
        plain_language_summary: "A short optional explanation."
      }).success
    ).toBe(false);
  });

  it("requires exact one to one finding insight identities when insights are present", () => {
    const finding = {
      id: "018f47a0-7b8b-7ae1-9f30-000000000001",
      fingerprint: `sha256:${"1".repeat(64)}`,
      scan_id: "018f47a0-7b8b-7ae1-9f30-000000000002",
      project_id: "018f47a0-7b8b-7ae1-9f30-000000000003",
      rule_id: "SEC_SECRET_007",
      rule_version: "1.0.0",
      engine: { name: "vybentis_repository", version: "1.0.0" },
      category: "security",
      severity: "critical",
      confidence: "confirmed",
      state: "open",
      title: "A deterministic finding",
      evidence: [
        {
          kind: "repository_source",
          asset_identity: ".env.production",
          stable_location: ".env.production:3",
          observed_at: "2026-08-24T01:00:00.000Z"
        }
      ],
      remediation: {
        summary: "Rotate the credential.",
        verification: ["Rescan the repository."]
      },
      standards: ["CWE-798"],
      first_seen_at: "2026-08-24T01:00:00.000Z",
      last_seen_at: "2026-08-24T01:00:00.000Z"
    };
    const insight = {
      finding_id: finding.id,
      rule_id: finding.rule_id,
      rule_version: finding.rule_version,
      locale: "en",
      description: "A deterministic description.",
      why_it_matters: "A deterministic impact statement.",
      agent_prompt: "A deterministic bounded agent prompt.",
      verification_explanation: "1. Rescan the repository.",
      generated_by: "deterministic",
      explanation_schema_version: "1.0.0"
    };
    const report = {
      schema_version: "2",
      generated_at: "2026-08-24T01:00:01.000Z",
      locale: "en",
      rule_pack_version: "1.0.0",
      scan: {
        id: finding.scan_id,
        project_id: finding.project_id,
        entitlement_id: "018f47a0-7b8b-7ae1-9f30-000000000004",
        profile: "complete",
        target: "https://example.com/",
        state: "partial",
        launch_gate: "blocked",
        coverage: [],
        findings: [finding],
        is_rescan: false,
        created_at: "2026-08-24T00:59:00.000Z",
        completed_at: "2026-08-24T01:00:00.000Z"
      },
      scores: {
        policy_version: "2.0.0",
        status: "unavailable",
        overall: null,
        eligible_weight: 0,
        applicable_weight: 0,
        categories: []
      },
      finding_insights: [insight],
      scope: {
        observed: [],
        inferred: [],
        not_tested: ["No score was available."],
        not_applicable: []
      },
      limitations: ["Historical test limitation."]
    };

    expect(reportSnapshotV2Schema.safeParse(report).success).toBe(true);
    expect(
      reportSnapshotV2Schema.safeParse({
        ...report,
        finding_insights: [{ ...insight, rule_version: "9.9.9" }]
      }).success
    ).toBe(false);
    expect(
      reportSnapshotV2Schema.safeParse({
        ...report,
        finding_insights: []
      }).success
    ).toBe(false);
    const historical: Record<string, unknown> = { ...report };
    delete historical.finding_insights;
    expect(reportSnapshotV2Schema.safeParse(historical).success).toBe(true);
  });

  it("requires a reason whenever a check execution did not complete", () => {
    const execution = {
      engine: { name: "vybentis-repository", version: "1.0.0" },
      scope: "repository",
      state: "incomplete",
      categories: ["security"],
      rule_ids: ["SEC_SECRET_019"],
      verifier_version: "1.0.0"
    };

    expect(checkExecutionApiSchema.safeParse(execution).success).toBe(false);
    expect(
      checkExecutionApiSchema.safeParse({
        ...execution,
        reason: "The repository engine reached its bounded file limit."
      }).success
    ).toBe(true);
  });

  it("publishes only bounded snake case customer check execution fields", () => {
    const execution = checkExecutionApiSchema.parse({
      engine: { name: "vybentis_browser", version: "1.0.0" },
      scope: "public_url",
      state: "incomplete",
      categories: ["security", "performance"],
      rule_ids: ["SEC_HEADER_001"],
      verifier_version: "1.0.0",
      reason: "The bounded browser audit did not complete."
    });

    expect(execution).toEqual({
      engine: { name: "vybentis_browser", version: "1.0.0" },
      scope: "public_url",
      state: "incomplete",
      categories: ["security", "performance"],
      rule_ids: ["SEC_HEADER_001"],
      verifier_version: "1.0.0",
      reason: "The bounded browser audit did not complete."
    });
    expect(execution).not.toHaveProperty("attempt_id");
    expect(execution).not.toHaveProperty("commands");
  });

  it("materializes an empty check list for a newly created Complete Scan", () => {
    const created = completeScanSchema.parse({
      id: "018f47a0-7b8b-7ae1-9f30-111111111111",
      project_id: "018f47a0-7b8b-7ae1-9f30-222222222222",
      entitlement_id: "018f47a0-7b8b-7ae1-9f30-333333333333",
      profile: "complete",
      target: "https://example.com/",
      state: "created",
      launch_gate: "review",
      launch_gate_decision: {
        gate: "review",
        blocker_rule_ids: [],
        review_rule_ids: [],
        coverage_complete: false
      },
      coverage: [],
      findings: [],
      rule_pack_version: "1.0.0",
      scoring_policy_version: "2.0.0",
      scores: null,
      is_rescan: false,
      created_at: "2026-08-24T00:00:00.000Z",
      completed_at: null
    });

    expect(created.checks).toEqual([]);
  });

  it("redacts tokens and raw operational errors from customer check reasons", () => {
    for (const reason of [
      "access_token=ghp_abcdefghijklmnopqrstuvwxyz123456 Browser unavailable.", // gitleaks:allow synthetic redaction assertion
      "Error: spawn /usr/local/bin/private-scanner ENOENT\\n at run (worker.ts:10:2)"
    ]) {
      const sanitized = sanitizeCheckExecutionReason(reason);
      expect(sanitized).toBe(
        "The check did not complete. Operational details were redacted."
      );
      expect(sanitized).not.toMatch(
        /ghp_|\/usr\/local|private-scanner|spawn|access_token/i
      );
    }
  });

  it("bounds canonical GitHub repository identity components", () => {
    const api = {
      provider: "github",
      owner: "core-industry",
      name: "a".repeat(100),
      requested_ref: "main",
      commit_sha: "0123456789abcdef0123456789abcdef01234567"
    };

    expect(repositoryProvenanceApiSchema.safeParse(api).success).toBe(true);
    expect(
      repositoryProvenanceApiSchema.safeParse({
        ...api,
        name: "a".repeat(101)
      }).success
    ).toBe(false);
  });
});
