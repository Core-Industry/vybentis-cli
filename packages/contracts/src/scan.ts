import { z } from "zod";

import { coverageReasonCodeSchema, findingApiSchema } from "./finding.js";
import { repositoryProvenanceApiSchema } from "./repository-provenance.js";
import { categorySchema, ruleIdSchema, semanticVersionSchema } from "./rule.js";
import {
  COMPLETE_READINESS_CATEGORIES,
  readinessScoresSchema
} from "./score.js";

export const localeSchema = z.enum(["en", "de"]);

export const launchGateSchema = z.enum([
  "blocked",
  "review",
  "ready",
  "verified"
]);

export const scanStateSchema = z.enum([
  "created",
  "validating",
  "queued",
  "running",
  "normalizing",
  "scoring",
  "reporting",
  "completed",
  "partial",
  "cancelled",
  "failed",
  "expired"
]);

export const checkStateSchema = z.enum([
  "completed",
  "blocked",
  "incomplete",
  "not_tested",
  "not_applicable"
]);

function isControlCharacter(character: string): boolean {
  const code = character.codePointAt(0) ?? 0;
  return code <= 0x1f || code === 0x7f;
}

const ansiEscapePattern = new RegExp(
  `${String.fromCodePoint(0x1b)}\\[[0-?]*[ -/]*[@-~]`,
  "g"
);

const checkExecutionReasonSchema = z
  .string()
  .min(1)
  .max(500)
  .refine((value) => ![...value].some(isControlCharacter), {
    message: "Check execution reasons must not contain control characters"
  });

/**
 * Removes operational details that must never cross the customer contract.
 * Check execution reasons are explanatory coverage metadata, not raw stderr.
 */
export function sanitizeCheckExecutionReason(
  value: string | null | undefined
): string | undefined {
  if (value === null || value === undefined) return undefined;

  let reason = value
    .normalize("NFC")
    .replace(ansiEscapePattern, "")
    .split("")
    .map((character) => (isControlCharacter(character) ? " " : character))
    .join("")
    .replace(/\s+/g, " ")
    .trim();
  if (!reason) return undefined;

  if (
    /(?:^|\s)(?:at\s+\S+\s*\(|(?:type|syntax|reference|range)?error\s*:|spawn\s+\S+|exec(?:file)?\s+|stderr\s*:|stdout\s*:|command\s*:)/iu.test(
      reason
    ) ||
    /\b(?:access[_ -]?token|api[_ -]?key|authorization|bearer|client[_ -]?secret|password|private[_ -]?key|secret|service[_ -]?role|signing[_ -]?key)\s*[:=]/iu.test(
      reason
    ) ||
    /\b(?:gh[oprsu]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})?)\b/u.test(
      reason
    )
  ) {
    return "The check did not complete. Operational details were redacted.";
  }

  reason = reason
    .replace(
      /\b((?:access[_ -]?token|api[_ -]?key|authorization|bearer|client[_ -]?secret|password|private[_ -]?key|secret|service[_ -]?role|signing[_ -]?key)\s*[:=]\s*)([^\s,;]+)/giu,
      "$1[redacted]"
    )
    .replace(
      /\b(?:gh[oprsu]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,}|whsec_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})?)\b/gu,
      "[redacted]"
    )
    .replace(/(?:^|\s)(?:\/[A-Za-z0-9._-]+){3,}(?=\s|$)/gu, " [redacted-path]")
    .replace(/\b[A-Za-z0-9+/=_-]{48,}\b/gu, "[redacted]")
    .replace(/\s+/g, " ")
    .trim();

  if (!reason) return undefined;
  return reason.length <= 500 ? reason : `${reason.slice(0, 497).trimEnd()}...`;
}

export const checkExecutionApiSchema = z
  .object({
    engine: z
      .object({
        name: z.string().min(1).max(100),
        version: semanticVersionSchema
      })
      .strict(),
    scope: z.enum(["public_url", "repository"]),
    state: checkStateSchema,
    categories: z.array(categorySchema).min(1).max(8),
    rule_ids: z.array(ruleIdSchema).max(500),
    verifier_version: semanticVersionSchema,
    reason: checkExecutionReasonSchema.optional(),
    reason_code: coverageReasonCodeSchema.optional()
  })
  .strict()
  .superRefine((execution, context) => {
    if (execution.state !== "completed" && execution.reason === undefined) {
      context.addIssue({
        code: "custom",
        message: `Execution state ${execution.state} requires a reason`,
        path: ["reason"]
      });
    }
  });

export const categoryCoverageSchema = z
  .object({
    category: categorySchema,
    state: checkStateSchema,
    reason: z.string().min(1).optional(),
    reason_code: coverageReasonCodeSchema.optional()
  })
  .strict()
  .superRefine((value, context) => {
    const requiresReason =
      value.state === "blocked" ||
      value.state === "incomplete" ||
      value.state === "not_tested";

    if (requiresReason && value.reason === undefined) {
      context.addIssue({
        code: "custom",
        message: `Coverage state ${value.state} requires a reason`,
        path: ["reason"]
      });
    }
  });

const sortedUniqueRuleIdsSchema = z
  .array(ruleIdSchema)
  .superRefine((ruleIds, context) => {
    const sorted = [...new Set(ruleIds)].sort();
    if (
      sorted.length !== ruleIds.length ||
      sorted.some((ruleId, index) => ruleId !== ruleIds[index])
    ) {
      context.addIssue({
        code: "custom",
        message: "Launch Gate rule IDs must be unique and sorted"
      });
    }
  });

export const launchGateDecisionApiSchema = z
  .object({
    gate: launchGateSchema,
    blocker_rule_ids: sortedUniqueRuleIdsSchema,
    review_rule_ids: sortedUniqueRuleIdsSchema,
    coverage_complete: z.boolean()
  })
  .strict()
  .superRefine((decision, context) => {
    const blockers = new Set(decision.blocker_rule_ids);
    if (decision.review_rule_ids.some((ruleId) => blockers.has(ruleId))) {
      context.addIssue({
        code: "custom",
        message: "A rule cannot be both a blocker and a review reason",
        path: ["review_rule_ids"]
      });
    }
  });

type LiveScanAssessment = Readonly<{
  state: z.infer<typeof scanStateSchema>;
  launch_gate: z.infer<typeof launchGateSchema>;
  launch_gate_decision: z.infer<typeof launchGateDecisionApiSchema>;
  coverage: readonly z.infer<typeof categoryCoverageSchema>[];
  scoring_policy_version: string;
  scores: z.infer<typeof readinessScoresSchema> | null;
}>;

function validateLiveAssessment(
  value: LiveScanAssessment,
  expectedCategories: readonly z.infer<typeof categorySchema>[],
  context: z.RefinementCtx
): void {
  if (value.launch_gate !== value.launch_gate_decision.gate) {
    context.addIssue({
      code: "custom",
      message: "Launch Gate scalar and decision must match",
      path: ["launch_gate_decision", "gate"]
    });
  }

  const coverageComplete =
    value.coverage.length > 0 &&
    value.coverage.every(({ state }) =>
      ["completed", "not_applicable"].includes(state)
    );
  if (value.launch_gate_decision.coverage_complete !== coverageComplete) {
    context.addIssue({
      code: "custom",
      message: "Launch Gate coverage decision does not match scan coverage",
      path: ["launch_gate_decision", "coverage_complete"]
    });
  }

  const terminalResult =
    value.state === "completed" || value.state === "partial";
  if (!terminalResult) {
    if (value.scores !== null) {
      context.addIssue({
        code: "custom",
        message: "Only completed or partial scans may expose scores",
        path: ["scores"]
      });
    }
    return;
  }

  const coverageByCategory = new Map<
    z.infer<typeof categorySchema>,
    z.infer<typeof categoryCoverageSchema>["state"]
  >();
  for (const [index, coverage] of value.coverage.entries()) {
    if (coverageByCategory.has(coverage.category)) {
      context.addIssue({
        code: "custom",
        message: `Duplicate coverage category ${coverage.category}`,
        path: ["coverage", index, "category"]
      });
    }
    coverageByCategory.set(coverage.category, coverage.state);
  }
  if (
    coverageByCategory.size !== expectedCategories.length ||
    expectedCategories.some((category) => !coverageByCategory.has(category))
  ) {
    context.addIssue({
      code: "custom",
      message: "Terminal scan coverage does not match its profile",
      path: ["coverage"]
    });
  }

  if (value.scores === null) {
    context.addIssue({
      code: "custom",
      message: "Terminal scan results require persisted scores",
      path: ["scores"]
    });
    return;
  }

  if (value.scores.policy_version !== value.scoring_policy_version) {
    context.addIssue({
      code: "custom",
      message: "Persisted scores must use the scan scoring policy",
      path: ["scores", "policy_version"]
    });
  }

  if (value.scores.status === "unavailable") return;

  const scoreByCategory = new Map(
    value.scores.categories.map((score) => [score.category, score] as const)
  );
  if (
    scoreByCategory.size !== expectedCategories.length ||
    expectedCategories.some((category) => !scoreByCategory.has(category))
  ) {
    context.addIssue({
      code: "custom",
      message: "Persisted score categories do not match the scan profile",
      path: ["scores", "categories"]
    });
  }
  for (const [category, coverage] of coverageByCategory) {
    if (scoreByCategory.get(category)?.coverage !== coverage) {
      context.addIssue({
        code: "custom",
        message: `Score coverage does not match ${category} scan coverage`,
        path: ["scores", "categories"]
      });
    }
  }

  if (value.state === "completed") {
    if (!coverageComplete || value.scores.status !== "complete") {
      context.addIssue({
        code: "custom",
        message: "Completed scans require complete score coverage",
        path: ["scores", "status"]
      });
    }
  } else if (coverageComplete || value.scores.status !== "partial") {
    context.addIssue({
      code: "custom",
      message: "Partial scans require an incomplete partial assessment",
      path: ["scores", "status"]
    });
  }
}

export const completeScanSchema = z
  .object({
    id: z.string().uuid(),
    project_id: z.string().uuid(),
    entitlement_id: z.string().uuid(),
    profile: z.literal("complete"),
    target: z.string().url(),
    repository: repositoryProvenanceApiSchema.nullable().optional(),
    state: scanStateSchema,
    launch_gate: launchGateSchema,
    launch_gate_decision: launchGateDecisionApiSchema,
    coverage: z.array(categoryCoverageSchema),
    checks: z.array(checkExecutionApiSchema).default([]),
    findings: z.array(findingApiSchema),
    rule_pack_version: semanticVersionSchema,
    scoring_policy_version: semanticVersionSchema,
    scores: readinessScoresSchema.nullable(),
    is_rescan: z.boolean(),
    created_at: z.string().datetime({ offset: true }),
    completed_at: z.string().datetime({ offset: true }).nullable()
  })
  .strict()
  .superRefine((value, context) =>
    validateLiveAssessment(value, COMPLETE_READINESS_CATEGORIES, context)
  );

export const completeScanPageSchema = z
  .object({
    data: z.array(completeScanSchema),
    next_cursor: z.string().nullable()
  })
  .strict();

export type Locale = z.infer<typeof localeSchema>;
export type LaunchGate = z.infer<typeof launchGateSchema>;
export type LaunchGateDecisionApi = z.infer<typeof launchGateDecisionApiSchema>;
export type ScanState = z.infer<typeof scanStateSchema>;
export type CheckState = z.infer<typeof checkStateSchema>;
export type CheckExecutionApi = z.infer<typeof checkExecutionApiSchema>;
export type CategoryCoverage = z.infer<typeof categoryCoverageSchema>;
export type CoverageReasonCode = z.infer<typeof coverageReasonCodeSchema>;
export type CompleteScan = z.infer<typeof completeScanSchema>;
export type CompleteScanPage = z.infer<typeof completeScanPageSchema>;
