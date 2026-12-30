import type {
  CategoryCoverage,
  Finding,
  LaunchGate
} from "@vybentis/contracts";

export type LaunchGateDecision = Readonly<{
  gate: LaunchGate;
  blockerRuleIds: readonly string[];
  reviewRuleIds: readonly string[];
  coverageComplete: boolean;
}>;

function stableRuleIds(ruleIds: readonly string[]): readonly string[] {
  return [...new Set(ruleIds)].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0
  );
}

export function evaluateLaunchGateDecision(
  findings: readonly Finding[],
  coverageComplete: boolean,
  options: Readonly<{
    verifiedScope?: boolean;
    additionalReviewRuleIds?: readonly string[];
  }> = {}
): LaunchGateDecision {
  const openFindings = findings.filter(
    (finding) => finding.state === "open" || finding.state === "accepted"
  );
  const blockerRuleIds = stableRuleIds(
    openFindings
      .filter(
        (finding) =>
          finding.severity === "critical" && finding.confidence === "confirmed"
      )
      .map((finding) => finding.ruleId)
  );
  const blockerRuleIdSet = new Set(blockerRuleIds);
  const reviewRuleIds = stableRuleIds([
    ...openFindings
      .filter(
        (finding) =>
          finding.severity === "high" ||
          (finding.severity === "critical" &&
            finding.confidence !== "confirmed")
      )
      .map((finding) => finding.ruleId),
    ...(options.additionalReviewRuleIds ?? [])
  ]).filter((ruleId) => !blockerRuleIdSet.has(ruleId));

  if (blockerRuleIds.length > 0) {
    return { gate: "blocked", blockerRuleIds, reviewRuleIds, coverageComplete };
  }
  if (reviewRuleIds.length > 0 || !coverageComplete) {
    return { gate: "review", blockerRuleIds, reviewRuleIds, coverageComplete };
  }

  return {
    gate: options.verifiedScope ? "verified" : "ready",
    blockerRuleIds,
    reviewRuleIds,
    coverageComplete
  };
}

export function evaluateLaunchGate(
  findings: readonly Finding[],
  coverage: readonly CategoryCoverage[],
  verifiedScope = false
): LaunchGateDecision {
  const coverageComplete =
    coverage.length > 0 &&
    coverage.every(
      ({ state }) => state === "completed" || state === "not_applicable"
    );
  return evaluateLaunchGateDecision(findings, coverageComplete, {
    verifiedScope
  });
}
