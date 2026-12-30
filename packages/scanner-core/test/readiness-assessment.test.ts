import type {
  Category,
  CategoryCoverage,
  Confidence,
  Finding
} from "@vybentis/contracts";
import { allRuleMetadata } from "@vybentis/rules";
import { describe, expect, it } from "vitest";

import {
  evaluateReadinessAssessment,
  READINESS_SCORING_POLICY,
  READINESS_SCORING_POLICY_VERSION
} from "../src/index.js";

const QUICK_CATEGORIES = [
  "security",
  "seo",
  "ai_readiness",
  "performance",
  "accessibility"
] as const satisfies readonly Category[];

const COMPLETE_CATEGORIES = [
  "security",
  "privacy",
  "reliability",
  "seo",
  "ai_readiness",
  "accessibility",
  "performance",
  "code_quality"
] as const satisfies readonly Category[];

function coverage(
  categories: readonly Category[],
  state: CategoryCoverage["state"] = "completed"
): readonly CategoryCoverage[] {
  return categories.map((category) => ({ category, state }));
}

function fingerprint(index: number): string {
  return `sha256:${index.toString(16).padStart(64, "0")}`;
}

function finding(index: number, overrides: Partial<Finding> = {}): Finding {
  return {
    id: `018f47a0-7b8b-7ae1-9f30-${index.toString().padStart(12, "0")}`,
    fingerprint: fingerprint(index),
    scanId: "018f47a0-7b8b-7ae1-9f30-222222222222",
    projectId: "018f47a0-7b8b-7ae1-9f30-111111111111",
    ruleId: "SEC_RLS_003",
    ruleVersion: "1.0.0",
    engine: { name: "fixture", version: "1.0.0" },
    category: "security",
    severity: "high",
    confidence: "confirmed",
    state: "open",
    title: "Fixture finding",
    evidence: [
      {
        kind: "fixture",
        assetIdentity: "example",
        stableLocation: "example",
        observedAt: "2026-08-23T13:00:00.000Z"
      }
    ],
    remediation: { summary: "Fix it", verification: ["Rescan"] },
    standards: [],
    firstSeenAt: "2026-08-23T13:00:00.000Z",
    lastSeenAt: "2026-08-23T13:00:00.000Z",
    ...overrides
  };
}

function categoryScore(
  assessment: ReturnType<typeof evaluateReadinessAssessment>,
  category: Category
): number | null | undefined {
  return assessment.scores.categories.find(
    (candidate) => candidate.category === category
  )?.score;
}

describe("readiness scoring policy 2.0.0 golden vectors", () => {
  it("publishes exact profile categories, factors, and catalog identities", () => {
    expect(READINESS_SCORING_POLICY_VERSION).toBe("2.0.0");
    expect(READINESS_SCORING_POLICY.profiles.quick).toEqual({
      categories: QUICK_CATEGORIES,
      allowedNotApplicable: []
    });
    expect(READINESS_SCORING_POLICY.profiles.complete).toEqual({
      categories: COMPLETE_CATEGORIES,
      allowedNotApplicable: ["reliability", "code_quality"]
    });
    expect(READINESS_SCORING_POLICY.confidenceFactorsBasisPoints).toEqual({
      confirmed: 10_000,
      high: 7_500,
      medium: 5_000,
      low: 2_500
    });

    const catalogIdentities = allRuleMetadata
      .map(({ id, version }) => `${id}@${version}`)
      .sort();
    expect(
      Object.keys(READINESS_SCORING_POLICY.ruleFactorsBasisPoints).sort()
    ).toEqual(catalogIdentities);
  });

  it("calculates a deterministic Quick Scan golden score", () => {
    const assessment = evaluateReadinessAssessment({
      profile: "quick",
      coverage: coverage(QUICK_CATEGORIES),
      findings: [
        finding(1),
        finding(2, {
          ruleId: "DEP_VULN_001",
          category: "seo",
          severity: "medium",
          confidence: "high"
        }),
        finding(3, {
          ruleId: "PAY_PRICE_001",
          category: "ai_readiness",
          severity: "high",
          confidence: "medium"
        })
      ]
    });

    expect(assessment).toMatchObject({
      profile: "quick",
      launchGate: {
        gate: "review",
        coverageComplete: true,
        blockerRuleIds: [],
        reviewRuleIds: ["PAY_PRICE_001", "SEC_RLS_003"]
      },
      scores: {
        policyVersion: "2.0.0",
        status: "complete",
        overall: 85,
        eligibleWeight: 77.5,
        applicableWeight: 77.5
      },
      coverageIssues: [],
      policyIssues: []
    });
    expect(
      assessment.scores.categories.map(({ category, score }) => ({
        category,
        score
      }))
    ).toEqual([
      { category: "security", score: 75 },
      { category: "seo", score: 91 },
      { category: "ai_readiness", score: 88 },
      { category: "performance", score: 100 },
      { category: "accessibility", score: 100 }
    ]);
  });

  it("allows only the two declared Complete Scan not-applicable categories", () => {
    const completeCoverage = coverage(COMPLETE_CATEGORIES).map((entry) =>
      ["reliability", "code_quality"].includes(entry.category)
        ? { ...entry, state: "not_applicable" as const }
        : entry
    );
    const assessment = evaluateReadinessAssessment({
      profile: "complete",
      coverage: completeCoverage,
      findings: []
    });

    expect(assessment).toMatchObject({
      launchGate: { gate: "ready", coverageComplete: true },
      scores: {
        status: "complete",
        overall: 100,
        eligibleWeight: 82.5,
        applicableWeight: 82.5
      },
      coverageIssues: [],
      policyIssues: []
    });
  });

  it("does not publish an Overall when applicable coverage is incomplete", () => {
    const completeCoverage = coverage(COMPLETE_CATEGORIES).map((entry) => {
      if (["reliability", "code_quality"].includes(entry.category)) {
        return { ...entry, state: "not_applicable" as const };
      }
      if (entry.category === "performance") {
        return {
          ...entry,
          state: "incomplete" as const,
          reason: "Browser budget expired."
        };
      }
      return entry;
    });
    const assessment = evaluateReadinessAssessment({
      profile: "complete",
      coverage: completeCoverage,
      findings: []
    });

    expect(assessment).toMatchObject({
      launchGate: { gate: "review", coverageComplete: false },
      scores: {
        status: "partial",
        overall: null,
        eligibleWeight: 75,
        applicableWeight: 82.5
      }
    });
    expect(categoryScore(assessment, "performance")).toBeNull();
  });

  it("fails closed for missing, duplicate, unexpected, and invalid coverage", () => {
    const assessment = evaluateReadinessAssessment({
      profile: "quick",
      findings: [],
      coverage: [
        { category: "security", state: "completed" },
        { category: "security", state: "completed" },
        { category: "seo", state: "not_applicable" },
        { category: "ai_readiness", state: "completed" },
        { category: "performance", state: "completed" },
        { category: "privacy", state: "completed" }
      ]
    });

    expect(assessment.coverageIssues).toEqual([
      { code: "duplicate_category", category: "security" },
      { code: "missing_category", category: "accessibility" },
      { code: "not_applicable_not_allowed", category: "seo" },
      { code: "unexpected_category", category: "privacy" }
    ]);
    expect(assessment.scores.categories).toMatchObject([
      { category: "security", coverage: "incomplete", score: null },
      { category: "seo", coverage: "incomplete", score: null },
      { category: "ai_readiness", coverage: "completed", score: 100 },
      { category: "performance", coverage: "completed", score: 100 },
      { category: "accessibility", coverage: "not_tested", score: null }
    ]);
    expect(assessment).toMatchObject({
      launchGate: { gate: "review", coverageComplete: false },
      scores: {
        status: "partial",
        overall: null,
        eligibleWeight: 17.5,
        applicableWeight: 77.5
      }
    });
  });

  it.each([
    ["quick", QUICK_CATEGORIES.length],
    ["complete", COMPLETE_CATEGORIES.length]
  ] as const)(
    "fails closed when %s coverage is empty",
    (profile, expectedMissingCategories) => {
      const assessment = evaluateReadinessAssessment({
        profile,
        coverage: [],
        findings: []
      });

      expect(assessment.coverageIssues).toHaveLength(expectedMissingCategories);
      expect(
        assessment.coverageIssues.every(
          ({ code }) => code === "missing_category"
        )
      ).toBe(true);
      expect(
        assessment.scores.categories.every(
          ({ coverage: state, score }) =>
            state === "not_tested" && score === null
        )
      ).toBe(true);
      expect(assessment).toMatchObject({
        launchGate: { gate: "review", coverageComplete: false },
        scores: {
          status: "partial",
          overall: null,
          eligibleWeight: 0
        }
      });
    }
  );

  it("counts accepted findings, ignores closed states, and deduplicates fingerprints", () => {
    const counted = finding(10, { state: "accepted" });
    const assessment = evaluateReadinessAssessment({
      profile: "quick",
      coverage: coverage(QUICK_CATEGORIES),
      findings: [
        counted,
        finding(11, { fingerprint: counted.fingerprint }),
        finding(12, { state: "resolved" }),
        finding(13, {
          ruleId: "SEC_UNKNOWN_999",
          state: "false_positive"
        })
      ]
    });

    expect(categoryScore(assessment, "security")).toBe(75);
    expect(assessment.policyIssues).toEqual([]);
    expect(assessment.launchGate.reviewRuleIds).toEqual(["SEC_RLS_003"]);
  });

  it.each([
    ["confirmed", 12],
    ["high", 9],
    ["medium", 6],
    ["low", 3]
  ] as const)(
    "applies the %s confidence factor to a medium finding",
    (confidence, expectedDeduction) => {
      const assessment = evaluateReadinessAssessment({
        profile: "quick",
        coverage: coverage(QUICK_CATEGORIES),
        findings: [
          finding(20, {
            ruleId: "SEC_RLS_010",
            severity: "medium",
            confidence
          })
        ]
      });

      expect(categoryScore(assessment, "security")).toBe(
        100 - expectedDeduction
      );
    }
  );

  it("accumulates all four confidence factors using integer basis points", () => {
    const identities: readonly [string, Confidence][] = [
      ["SEC_RLS_003", "confirmed"],
      ["SEC_RLS_004", "high"],
      ["SEC_RLS_010", "medium"],
      ["SEC_RLS_017", "low"]
    ];
    const assessment = evaluateReadinessAssessment({
      profile: "quick",
      coverage: coverage(QUICK_CATEGORIES),
      findings: identities.map(([ruleId, confidence], index) =>
        finding(30 + index, {
          ruleId,
          ruleVersion: "1.0.0",
          severity: "medium",
          confidence
        })
      )
    });

    expect(categoryScore(assessment, "security")).toBe(70);
  });

  it("fails closed for unsupported active rule IDs and versions without exposing evidence", () => {
    const unknown = finding(40, {
      ruleId: "SEC_UNKNOWN_999",
      ruleVersion: "1.0.0",
      severity: "medium",
      confidence: "low"
    });
    const assessment = evaluateReadinessAssessment({
      profile: "quick",
      coverage: coverage(QUICK_CATEGORIES),
      findings: [
        unknown,
        finding(41, {
          ...unknown,
          id: finding(41).id,
          fingerprint: fingerprint(41)
        }),
        finding(42, {
          ruleId: "PAY_PRICE_001",
          ruleVersion: "9.9.9",
          category: "ai_readiness",
          severity: "medium",
          confidence: "low"
        })
      ]
    });

    expect(assessment.policyIssues).toEqual([
      {
        code: "unsupported_rule_identity",
        ruleId: "PAY_PRICE_001",
        ruleVersion: "9.9.9"
      },
      {
        code: "unsupported_rule_identity",
        ruleId: "SEC_UNKNOWN_999",
        ruleVersion: "1.0.0"
      }
    ]);
    expect(JSON.stringify(assessment.policyIssues)).not.toContain("evidence");
    expect(assessment).toMatchObject({
      launchGate: {
        gate: "review",
        coverageComplete: true,
        reviewRuleIds: ["PAY_PRICE_001", "SEC_UNKNOWN_999"]
      },
      scores: {
        status: "partial",
        overall: null,
        eligibleWeight: 32.5,
        applicableWeight: 77.5
      }
    });
    expect(categoryScore(assessment, "security")).toBeNull();
    expect(categoryScore(assessment, "ai_readiness")).toBeNull();
  });

  it("derives a blocked Gate and numeric score from the same assessment", () => {
    const assessment = evaluateReadinessAssessment({
      profile: "quick",
      coverage: coverage(QUICK_CATEGORIES),
      findings: [
        finding(50, {
          ruleId: "SEC_SECRET_019",
          ruleVersion: "1.1.0",
          severity: "critical",
          confidence: "confirmed"
        })
      ]
    });

    expect(assessment).toMatchObject({
      launchGate: {
        gate: "blocked",
        coverageComplete: true,
        blockerRuleIds: ["SEC_SECRET_019"]
      },
      scores: { status: "complete", overall: 82 }
    });
    expect(categoryScore(assessment, "security")).toBe(60);
  });
});
