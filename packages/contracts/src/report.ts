import { z } from "zod";

import { findingApiSchema } from "./finding.js";
import { repositoryProvenanceApiSchema } from "./repository-provenance.js";
import { categorySchema, ruleIdSchema, semanticVersionSchema } from "./rule.js";
import {
  categoryCoverageSchema,
  checkExecutionApiSchema,
  checkStateSchema,
  launchGateSchema,
  localeSchema,
  scanStateSchema
} from "./scan.js";
import { readinessScoresSchema } from "./score.js";

const reportInsightTextSchema = z.string().trim().min(1).max(4_000);

function containsAsciiControl(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code <= 31 || code === 127) return true;
  }
  return false;
}

const reportInsightAiTextSchema = z
  .string()
  .trim()
  .min(1)
  .max(1_000)
  .refine((value) => !containsAsciiControl(value), {
    message: "report_insight_ai_text_control_character"
  });

export const reportFindingEnrichmentSchema = z
  .object({
    finding_id: z.string().uuid(),
    plain_language_summary: reportInsightAiTextSchema.optional(),
    priority_reason: reportInsightAiTextSchema.optional(),
    uncertainty: reportInsightAiTextSchema.optional()
  })
  .strict()
  .refine(
    (value) =>
      value.plain_language_summary !== undefined ||
      value.priority_reason !== undefined ||
      value.uncertainty !== undefined,
    { message: "report_finding_enrichment_empty" }
  );

export const findingInsightSchema = z
  .object({
    finding_id: z.string().uuid(),
    rule_id: ruleIdSchema,
    rule_version: semanticVersionSchema,
    locale: localeSchema,
    description: reportInsightTextSchema,
    why_it_matters: reportInsightTextSchema,
    agent_prompt: z.string().trim().min(1).max(12_000),
    verification_explanation: z.string().trim().min(1).max(6_000),
    generated_by: z.enum([
      "deterministic",
      "deterministic_with_mistral",
      "deterministic_with_qwen"
    ]),
    explanation_schema_version: semanticVersionSchema,
    plain_language_summary: reportInsightAiTextSchema.optional(),
    priority_reason: reportInsightAiTextSchema.optional(),
    uncertainty: reportInsightAiTextSchema.optional(),
    model: z.string().trim().min(1).max(200).optional()
  })
  .strict()
  .superRefine((value, context) => {
    const hasAiText =
      value.plain_language_summary !== undefined ||
      value.priority_reason !== undefined ||
      value.uncertainty !== undefined;
    if (value.generated_by === "deterministic") {
      if (hasAiText || value.model !== undefined) {
        context.addIssue({
          code: "custom",
          message: "deterministic_finding_insight_contains_ai_fields"
        });
      }
      return;
    }
    if (!hasAiText || value.model === undefined) {
      context.addIssue({
        code: "custom",
        message: "mistral_finding_insight_missing_ai_fields"
      });
    }
  });

export const reportScanV1Schema = z
  .object({
    id: z.string().uuid(),
    project_id: z.string().uuid(),
    entitlement_id: z.string().uuid(),
    profile: z.literal("complete"),
    target: z.string().url(),
    repository: repositoryProvenanceApiSchema.nullable().optional(),
    state: scanStateSchema,
    launch_gate: launchGateSchema,
    coverage: z.array(categoryCoverageSchema),
    // Optional without a default so parsing and hashing historical v1 and v2
    // snapshots cannot silently add a field that was never persisted.
    checks: z.array(checkExecutionApiSchema).optional(),
    findings: z.array(findingApiSchema),
    is_rescan: z.boolean(),
    created_at: z.string().datetime({ offset: true }),
    completed_at: z.string().datetime({ offset: true }).nullable()
  })
  .strict();

export const reportCategoryScoreSchema = z
  .object({
    category: categorySchema,
    coverage: checkStateSchema,
    score: z.number().int().min(0).max(100).nullable()
  })
  .strict();

const reportScopeSchema = z
  .object({
    observed: z.array(z.string()),
    inferred: z.array(z.string()),
    not_tested: z.array(z.string()),
    not_applicable: z.array(z.string())
  })
  .strict();

export const reportSnapshotV1Schema = z
  .object({
    schema_version: z.literal("1"),
    generated_at: z.string().datetime({ offset: true }),
    locale: localeSchema,
    rule_pack_version: semanticVersionSchema,
    scan: reportScanV1Schema,
    scores: z
      .object({
        policy_version: semanticVersionSchema,
        overall: z.number().int().min(0).max(100).nullable(),
        categories: z.array(reportCategoryScoreSchema)
      })
      .strict(),
    scope: reportScopeSchema,
    limitations: z.array(z.string().min(1)).min(1)
  })
  .strict();

const reportSnapshotV2ObjectSchema = z
  .object({
    schema_version: z.literal("2"),
    generated_at: z.string().datetime({ offset: true }),
    locale: localeSchema,
    rule_pack_version: semanticVersionSchema,
    scan: reportScanV1Schema,
    scores: readinessScoresSchema,
    // Optional without a default. Historical schema version 2 snapshots did
    // not contain finding insights and their canonical content hash must not
    // change when they are read after this contract was introduced.
    finding_insights: z.array(findingInsightSchema).optional(),
    scope: reportScopeSchema,
    limitations: z.array(z.string().min(1)).min(1)
  })
  .strict();

export const reportSnapshotV2Schema = reportSnapshotV2ObjectSchema.superRefine(
  (snapshot, context) => {
    if (snapshot.finding_insights === undefined) return;

    const findings = new Map(
      snapshot.scan.findings.map((finding) => [finding.id, finding] as const)
    );
    const seen = new Set<string>();
    for (const insight of snapshot.finding_insights) {
      const finding = findings.get(insight.finding_id);
      if (
        !finding ||
        seen.has(insight.finding_id) ||
        insight.rule_id !== finding.rule_id ||
        insight.rule_version !== finding.rule_version ||
        insight.locale !== snapshot.locale
      ) {
        context.addIssue({
          code: "custom",
          message: "report_finding_insight_identity_mismatch",
          path: ["finding_insights"]
        });
        return;
      }
      seen.add(insight.finding_id);
    }
    if (seen.size !== findings.size) {
      context.addIssue({
        code: "custom",
        message: "report_finding_insight_coverage_mismatch",
        path: ["finding_insights"]
      });
    }
  }
);

export const reportSnapshotSchema = z.union([
  reportSnapshotV1Schema,
  reportSnapshotV2Schema
]);

export type ReportCategoryScore = z.infer<typeof reportCategoryScoreSchema>;
export type ReportFindingEnrichment = z.infer<
  typeof reportFindingEnrichmentSchema
>;

export type FindingInsight = z.infer<typeof findingInsightSchema>;
export type ReportSnapshot = z.infer<typeof reportSnapshotSchema>;
export type ReportSnapshotV1 = z.infer<typeof reportSnapshotV1Schema>;
export type ReportSnapshotV2 = z.infer<typeof reportSnapshotV2Schema>;
