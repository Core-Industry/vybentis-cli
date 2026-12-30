import type {
  Category,
  CategoryCoverage,
  Confidence,
  Finding,
  Severity
} from "@vybentis/contracts";

import {
  evaluateLaunchGateDecision,
  type LaunchGateDecision
} from "./launch-gate.js";

export const READINESS_SCORING_POLICY_VERSION = "2.0.0" as const;

export type ReadinessProfile = "quick" | "complete";

export type ReadinessCoverageIssue = Readonly<{
  code:
    | "duplicate_category"
    | "missing_category"
    | "not_applicable_not_allowed"
    | "unexpected_category";
  category: Category;
}>;

export type ReadinessPolicyIssue = Readonly<{
  code: "unsupported_rule_identity";
  ruleId: string;
  ruleVersion: string;
}>;

export type ReadinessCategoryScore = Readonly<{
  category: Category;
  coverage: CategoryCoverage["state"];
  weight: number;
  score: number | null;
}>;

export type ReadinessScores = Readonly<{
  policyVersion: typeof READINESS_SCORING_POLICY_VERSION;
  status: "complete" | "partial";
  overall: number | null;
  eligibleWeight: number;
  applicableWeight: number;
  categories: readonly ReadinessCategoryScore[];
}>;

export type ReadinessAssessment = Readonly<{
  profile: ReadinessProfile;
  launchGate: LaunchGateDecision;
  scores: ReadinessScores;
  coverageIssues: readonly ReadinessCoverageIssue[];
  policyIssues: readonly ReadinessPolicyIssue[];
}>;

export type ReadinessAssessmentInput = Readonly<{
  profile: ReadinessProfile;
  findings: readonly Finding[];
  coverage: readonly CategoryCoverage[];
  verifiedScope?: boolean;
}>;

export type ReadinessScoringPolicy = Readonly<{
  version: typeof READINESS_SCORING_POLICY_VERSION;
  profiles: Readonly<
    Record<
      ReadinessProfile,
      Readonly<{
        categories: readonly Category[];
        allowedNotApplicable: readonly Category[];
      }>
    >
  >;
  categoryWeights: Readonly<Record<Category, number>>;
  severityDeductionsBasisPoints: Readonly<Record<Severity, number>>;
  confidenceFactorsBasisPoints: Readonly<Record<Confidence, number>>;
  ruleFactorsBasisPoints: Readonly<Record<string, number>>;
}>;

const QUICK_CATEGORIES = Object.freeze([
  "security",
  "seo",
  "ai_readiness",
  "performance",
  "accessibility"
] as const) satisfies readonly Category[];

const COMPLETE_CATEGORIES = Object.freeze([
  "security",
  "privacy",
  "reliability",
  "seo",
  "ai_readiness",
  "accessibility",
  "performance",
  "code_quality"
] as const) satisfies readonly Category[];

const COMPLETE_OPTIONAL_CATEGORIES = Object.freeze([
  "reliability",
  "code_quality"
] as const) satisfies readonly Category[];

const FULL_RULE_FACTORS = Object.freeze({
  "DEP_VULN_001@1.0.0": 10_000,
  "PAY_PRICE_001@1.0.0": 10_000,
  "PAY_WEBHOOK_001@1.0.0": 10_000,
  "REL_AICOST_001@1.0.0": 10_000,
  "SEC_FIREBASE_001@1.0.0": 10_000,
  "SEC_RLS_003@1.0.0": 10_000,
  "SEC_RLS_004@1.0.0": 10_000,
  "SEC_RLS_010@1.0.0": 10_000,
  "SEC_RLS_017@1.0.0": 10_000,
  "SEC_SECRET_001@1.0.0": 10_000,
  "SEC_SECRET_004@1.0.0": 10_000,
  "SEC_SECRET_007@1.0.0": 10_000,
  "SEC_SECRET_008@1.0.0": 10_000,
  "SEC_SECRET_009@1.0.0": 10_000,
  "SEC_SECRET_010@1.0.0": 10_000,
  "SEC_SECRET_011@1.0.0": 10_000,
  "SEC_SECRET_019@1.1.0": 10_000,
  "SEC_STATIC_001@1.0.0": 10_000
} as const) satisfies Readonly<Record<string, number>>;

const PROFILE_POLICIES = Object.freeze({
  quick: Object.freeze({
    categories: QUICK_CATEGORIES,
    allowedNotApplicable: Object.freeze([] as const)
  }),
  complete: Object.freeze({
    categories: COMPLETE_CATEGORIES,
    allowedNotApplicable: COMPLETE_OPTIONAL_CATEGORIES
  })
}) satisfies ReadinessScoringPolicy["profiles"];

export const READINESS_SCORING_POLICY: ReadinessScoringPolicy = Object.freeze({
  version: READINESS_SCORING_POLICY_VERSION,
  profiles: PROFILE_POLICIES,
  categoryWeights: Object.freeze({
    security: 35,
    privacy: 5,
    reliability: 7.5,
    seo: 15,
    ai_readiness: 10,
    accessibility: 10,
    performance: 7.5,
    code_quality: 10
  }),
  severityDeductionsBasisPoints: Object.freeze({
    critical: 4_000,
    high: 2_500,
    medium: 1_200,
    low: 500,
    info: 0
  }),
  confidenceFactorsBasisPoints: Object.freeze({
    confirmed: 10_000,
    high: 7_500,
    medium: 5_000,
    low: 2_500
  }),
  ruleFactorsBasisPoints: FULL_RULE_FACTORS
});

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4
};

const CONFIDENCE_ORDER: Readonly<Record<Confidence, number>> = {
  confirmed: 0,
  high: 1,
  medium: 2,
  low: 3
};

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function compareActiveFindings(left: Finding, right: Finding): number {
  return (
    SEVERITY_ORDER[left.severity] - SEVERITY_ORDER[right.severity] ||
    CONFIDENCE_ORDER[left.confidence] - CONFIDENCE_ORDER[right.confidence] ||
    compareText(left.ruleId, right.ruleId) ||
    compareText(left.ruleVersion, right.ruleVersion) ||
    compareText(left.category, right.category) ||
    compareText(left.id, right.id)
  );
}

function isActive(finding: Finding): boolean {
  return finding.state === "open" || finding.state === "accepted";
}

function deduplicateActiveFindings(
  findings: readonly Finding[]
): readonly Finding[] {
  const byFingerprint = new Map<string, Finding>();
  const activeFindings = findings.filter(isActive).sort(compareActiveFindings);

  for (const finding of activeFindings) {
    if (!byFingerprint.has(finding.fingerprint)) {
      byFingerprint.set(finding.fingerprint, finding);
    }
  }

  return [...byFingerprint.values()];
}

function ruleIdentity(finding: Finding): string {
  return `${finding.ruleId}@${finding.ruleVersion}`;
}

function collectPolicyIssues(
  findings: readonly Finding[]
): readonly ReadinessPolicyIssue[] {
  const issues = new Map<string, ReadinessPolicyIssue>();

  for (const finding of findings.filter(isActive)) {
    const identity = ruleIdentity(finding);
    if (
      READINESS_SCORING_POLICY.ruleFactorsBasisPoints[identity] === undefined
    ) {
      issues.set(identity, {
        code: "unsupported_rule_identity",
        ruleId: finding.ruleId,
        ruleVersion: finding.ruleVersion
      });
    }
  }

  return [...issues.values()].sort(
    (left, right) =>
      compareText(left.ruleId, right.ruleId) ||
      compareText(left.ruleVersion, right.ruleVersion)
  );
}

function compareCoverageIssues(
  left: ReadinessCoverageIssue,
  right: ReadinessCoverageIssue
): number {
  return (
    compareText(left.code, right.code) ||
    compareText(left.category, right.category)
  );
}

function normalizeCoverage(
  profile: ReadinessProfile,
  coverage: readonly CategoryCoverage[]
): Readonly<{
  categories: readonly Readonly<{
    category: Category;
    state: CategoryCoverage["state"];
  }>[];
  issues: readonly ReadinessCoverageIssue[];
}> {
  const profilePolicy = READINESS_SCORING_POLICY.profiles[profile];
  const expected = new Set<Category>(profilePolicy.categories);
  const allowedNotApplicable = new Set<Category>(
    profilePolicy.allowedNotApplicable
  );
  const byCategory = new Map<Category, CategoryCoverage[]>();
  const issues = new Map<string, ReadinessCoverageIssue>();

  const addIssue = (issue: ReadinessCoverageIssue): void => {
    issues.set(`${issue.code}\u001f${issue.category}`, issue);
  };

  for (const entry of coverage) {
    if (!expected.has(entry.category)) {
      addIssue({ code: "unexpected_category", category: entry.category });
      continue;
    }
    const entries = byCategory.get(entry.category) ?? [];
    entries.push(entry);
    byCategory.set(entry.category, entries);
  }

  const categories = profilePolicy.categories.map((category) => {
    const entries = byCategory.get(category) ?? [];
    const firstEntry = entries[0];
    if (firstEntry === undefined) {
      addIssue({ code: "missing_category", category });
      return { category, state: "not_tested" as const };
    }
    if (entries.length > 1) {
      addIssue({ code: "duplicate_category", category });
    }
    if (
      entries.some(({ state }) => state === "not_applicable") &&
      !allowedNotApplicable.has(category)
    ) {
      addIssue({ code: "not_applicable_not_allowed", category });
    }
    if (
      entries.length > 1 ||
      (firstEntry.state === "not_applicable" &&
        !allowedNotApplicable.has(category))
    ) {
      return { category, state: "incomplete" as const };
    }
    return { category, state: firstEntry.state };
  });

  return {
    categories,
    issues: [...issues.values()].sort(compareCoverageIssues)
  };
}

function scoreDeductionBasisPoints(finding: Finding): number | null {
  const ruleFactor =
    READINESS_SCORING_POLICY.ruleFactorsBasisPoints[ruleIdentity(finding)];
  if (ruleFactor === undefined) {
    return null;
  }
  const severityDeduction =
    READINESS_SCORING_POLICY.severityDeductionsBasisPoints[finding.severity];
  const confidenceFactor =
    READINESS_SCORING_POLICY.confidenceFactorsBasisPoints[finding.confidence];

  return Math.round(
    (severityDeduction * confidenceFactor * ruleFactor) / 100_000_000
  );
}

export function evaluateReadinessAssessment(
  input: ReadinessAssessmentInput
): ReadinessAssessment {
  const normalizedCoverage = normalizeCoverage(input.profile, input.coverage);
  const deduplicatedFindings = deduplicateActiveFindings(input.findings);
  const policyIssues = collectPolicyIssues(input.findings);
  const unsupportedCategories = new Set<Category>();

  for (const finding of input.findings.filter(isActive)) {
    if (
      READINESS_SCORING_POLICY.ruleFactorsBasisPoints[ruleIdentity(finding)] ===
      undefined
    ) {
      unsupportedCategories.add(finding.category);
    }
  }

  const coverageComplete =
    normalizedCoverage.issues.length === 0 &&
    normalizedCoverage.categories.every(
      ({ state }) => state === "completed" || state === "not_applicable"
    );

  const categoryScores = normalizedCoverage.categories.map(
    ({ category, state }): ReadinessCategoryScore => {
      const weight = READINESS_SCORING_POLICY.categoryWeights[category];
      if (state !== "completed" || unsupportedCategories.has(category)) {
        return { category, coverage: state, weight, score: null };
      }

      const totalDeductionBasisPoints = deduplicatedFindings
        .filter((finding) => finding.category === category)
        .reduce((total, finding) => {
          const deduction = scoreDeductionBasisPoints(finding);
          return deduction === null ? total : total + deduction;
        }, 0);
      const score = Math.max(
        0,
        Math.round(100 - totalDeductionBasisPoints / 100)
      );
      return { category, coverage: state, weight, score };
    }
  );

  const eligibleWeight = categoryScores
    .filter(({ score }) => score !== null)
    .reduce((total, { weight }) => total + weight, 0);
  const applicableWeight = categoryScores
    .filter(({ coverage: state }) => state !== "not_applicable")
    .reduce((total, { weight }) => total + weight, 0);
  const status =
    coverageComplete && policyIssues.length === 0 ? "complete" : "partial";
  const overall =
    status === "complete" &&
    eligibleWeight === applicableWeight &&
    applicableWeight > 0
      ? Math.round(
          categoryScores.reduce(
            (total, category) =>
              total + (category.score ?? 0) * category.weight,
            0
          ) / applicableWeight
        )
      : null;
  const launchGate = evaluateLaunchGateDecision(
    deduplicatedFindings,
    coverageComplete,
    {
      ...(input.verifiedScope === undefined
        ? {}
        : { verifiedScope: input.verifiedScope }),
      additionalReviewRuleIds: policyIssues.map(({ ruleId }) => ruleId)
    }
  );

  return {
    profile: input.profile,
    launchGate,
    scores: {
      policyVersion: READINESS_SCORING_POLICY_VERSION,
      status,
      overall,
      eligibleWeight,
      applicableWeight,
      categories: categoryScores
    },
    coverageIssues: normalizedCoverage.issues,
    policyIssues
  };
}
