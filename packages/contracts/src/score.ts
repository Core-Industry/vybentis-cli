import { z } from "zod";

import {
  categorySchema,
  semanticVersionSchema,
  type Category
} from "./rule.js";

export const SCORING_POLICY_VERSION = "2.0.0" as const;
export const RULE_PACK_VERSION = "1.2.0" as const;

export const READINESS_CATEGORY_WEIGHTS = {
  security: 35,
  privacy: 5,
  reliability: 7.5,
  seo: 15,
  ai_readiness: 10,
  accessibility: 10,
  performance: 7.5,
  code_quality: 10
} as const satisfies Readonly<Record<Category, number>>;

export const QUICK_READINESS_CATEGORIES = [
  "security",
  "seo",
  "ai_readiness",
  "performance",
  "accessibility"
] as const satisfies readonly Category[];

export const COMPLETE_READINESS_CATEGORIES = [
  "security",
  "privacy",
  "reliability",
  "seo",
  "ai_readiness",
  "accessibility",
  "performance",
  "code_quality"
] as const satisfies readonly Category[];

export const readinessScoreStatusSchema = z.enum([
  "pending",
  "partial",
  "complete",
  "unavailable"
]);

export const readinessScoreCoverageSchema = z.enum([
  "completed",
  "blocked",
  "incomplete",
  "not_tested",
  "not_applicable"
]);

export const readinessCategoryScoreSchema = z
  .object({
    category: categorySchema,
    coverage: readinessScoreCoverageSchema,
    weight: z.number().min(0).max(100),
    score: z.number().int().min(0).max(100).nullable()
  })
  .strict()
  .superRefine((value, context) => {
    if (value.weight !== READINESS_CATEGORY_WEIGHTS[value.category]) {
      context.addIssue({
        code: "custom",
        message: `Unexpected score weight for ${value.category}`,
        path: ["weight"]
      });
    }
    if (value.coverage !== "completed" && value.score !== null) {
      context.addIssue({
        code: "custom",
        message: "Only completed score coverage may have a category score",
        path: ["score"]
      });
    }
  });

export const readinessScoresSchema = z
  .object({
    policy_version: semanticVersionSchema,
    status: readinessScoreStatusSchema,
    overall: z.number().int().min(0).max(100).nullable(),
    eligible_weight: z.number().min(0).max(100),
    applicable_weight: z.number().min(0).max(100),
    categories: z.array(readinessCategoryScoreSchema)
  })
  .strict()
  .superRefine((value, context) => {
    if (
      value.status !== "unavailable" &&
      value.policy_version !== SCORING_POLICY_VERSION
    ) {
      context.addIssue({
        code: "custom",
        message: "Score status requires a supported scoring policy",
        path: ["policy_version"]
      });
    }
    const seen = new Set<Category>();
    for (const [index, category] of value.categories.entries()) {
      if (seen.has(category.category)) {
        context.addIssue({
          code: "custom",
          message: `Duplicate score category ${category.category}`,
          path: ["categories", index, "category"]
        });
      }
      seen.add(category.category);
    }

    const eligibleWeight = value.categories
      .filter((category) => category.score !== null)
      .reduce((total, category) => total + category.weight, 0);
    const applicableWeight = value.categories
      .filter((category) => category.coverage !== "not_applicable")
      .reduce((total, category) => total + category.weight, 0);

    if (value.eligible_weight !== eligibleWeight) {
      context.addIssue({
        code: "custom",
        message: "Eligible weight does not match completed categories",
        path: ["eligible_weight"]
      });
    }
    if (value.applicable_weight !== applicableWeight) {
      context.addIssue({
        code: "custom",
        message: "Applicable weight does not match applicable categories",
        path: ["applicable_weight"]
      });
    }

    if (value.status === "unavailable") {
      if (value.overall !== null) {
        context.addIssue({
          code: "custom",
          message: "Unavailable scores cannot include an overall score",
          path: ["overall"]
        });
      }
      return;
    }

    const completeCoverage =
      value.categories.length > 0 &&
      value.categories.every((category) =>
        ["completed", "not_applicable"].includes(category.coverage)
      ) &&
      value.categories.every(
        (category) =>
          category.coverage !== "completed" || category.score !== null
      ) &&
      eligibleWeight === applicableWeight &&
      applicableWeight > 0;

    if (value.status === "complete") {
      if (!completeCoverage) {
        context.addIssue({
          code: "custom",
          message: "Complete scores require complete applicable coverage",
          path: ["status"]
        });
      }
      if (value.overall === null) {
        context.addIssue({
          code: "custom",
          message: "Complete scores require an overall score",
          path: ["overall"]
        });
      }
    } else if (value.overall !== null) {
      context.addIssue({
        code: "custom",
        message: "Only complete scores may include an overall score",
        path: ["overall"]
      });
    }
  });

export type ReadinessScoreStatus = z.infer<typeof readinessScoreStatusSchema>;
export type ReadinessCategoryScore = z.infer<
  typeof readinessCategoryScoreSchema
>;
export type ReadinessScores = z.infer<typeof readinessScoresSchema>;
