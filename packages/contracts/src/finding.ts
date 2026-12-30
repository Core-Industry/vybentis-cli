import { z } from "zod";

import {
  categorySchema,
  confidenceSchema,
  ruleIdSchema,
  semanticVersionSchema,
  severitySchema
} from "./rule.js";

export const sha256Schema = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const findingStateSchema = z.enum([
  "open",
  "accepted",
  "resolved",
  "false_positive"
]);

export const coverageStateSchema = z.enum([
  "completed",
  "blocked",
  "incomplete",
  "not_tested",
  "not_applicable"
]);

/**
 * Stable, machine-readable explanations for coverage that did not complete.
 * The human-readable `reason` remains the localized customer explanation.
 */
export const coverageReasonCodeSchema = z.enum([
  "worker_pending",
  "target_unreachable",
  "target_resolution_failed",
  "target_private_network",
  "target_outside_scan_boundary",
  "request_timeout",
  "response_budget_exceeded",
  "redirect_budget_exceeded",
  "http_error",
  "unsupported_content_encoding",
  "unsupported_character_encoding",
  "invalid_utf8",
  "non_html_response",
  "resource_fetch_failed",
  "resource_budget_exhausted",
  "scan_budget_exhausted",
  "resource_limit_reached",
  "scope_not_supported",
  "engine_unavailable",
  "engine_incomplete",
  "result_output_limit",
  "not_applicable"
]);

export const findingEvidenceSchema = z
  .object({
    kind: z.string().min(1),
    assetIdentity: z.string().min(1),
    location: z.string().min(1).optional(),
    stableLocation: z.string().min(1),
    excerpt: z.string().max(400).optional(),
    hash: sha256Schema.optional(),
    observedAt: z.string().datetime({ offset: true })
  })
  .strict();

export const findingSchema = z
  .object({
    id: z.string().uuid(),
    fingerprint: sha256Schema,
    scanId: z.string().uuid(),
    projectId: z.string().uuid(),
    ruleId: ruleIdSchema,
    ruleVersion: semanticVersionSchema,
    engine: z
      .object({
        name: z.string().min(1),
        version: semanticVersionSchema
      })
      .strict(),
    category: categorySchema,
    severity: severitySchema,
    confidence: confidenceSchema,
    state: findingStateSchema,
    title: z.string().min(1),
    evidence: z.array(findingEvidenceSchema).min(1),
    remediation: z
      .object({
        summary: z.string().min(1),
        verification: z.array(z.string().min(1)).min(1)
      })
      .strict(),
    standards: z.array(z.string().min(1)),
    firstSeenAt: z.string().datetime({ offset: true }),
    lastSeenAt: z.string().datetime({ offset: true })
  })
  .strict();

export const rawFindingSchema = findingSchema
  .omit({
    id: true,
    fingerprint: true,
    scanId: true,
    projectId: true,
    state: true,
    firstSeenAt: true,
    lastSeenAt: true
  })
  .strict();

export const engineResultSchema = z
  .object({
    engine: z
      .object({
        name: z.string().min(1),
        version: semanticVersionSchema
      })
      .strict(),
    coverage: coverageStateSchema,
    coverageReason: z.string().min(1).optional(),
    coverageReasonCode: coverageReasonCodeSchema.optional(),
    findings: z.array(rawFindingSchema)
  })
  .strict();

export const findingApiSchema = z
  .object({
    id: z.string().uuid(),
    fingerprint: sha256Schema,
    scan_id: z.string().uuid(),
    project_id: z.string().uuid(),
    rule_id: ruleIdSchema,
    rule_version: semanticVersionSchema,
    engine: z
      .object({
        name: z.string().min(1),
        version: semanticVersionSchema
      })
      .strict(),
    category: categorySchema,
    severity: severitySchema,
    confidence: confidenceSchema,
    state: findingStateSchema,
    title: z.string().min(1),
    evidence: z
      .array(
        z
          .object({
            kind: z.string().min(1),
            asset_identity: z.string().min(1),
            location: z.string().min(1).optional(),
            stable_location: z.string().min(1),
            excerpt: z.string().max(400).optional(),
            hash: sha256Schema.optional(),
            observed_at: z.string().datetime({ offset: true })
          })
          .strict()
      )
      .min(1),
    remediation: z
      .object({
        summary: z.string().min(1),
        verification: z.array(z.string().min(1)).min(1)
      })
      .strict(),
    standards: z.array(z.string().min(1)),
    first_seen_at: z.string().datetime({ offset: true }),
    last_seen_at: z.string().datetime({ offset: true })
  })
  .strict();

export const verificationRunStatusSchema = z.enum([
  "queued",
  "completed",
  "failed"
]);

export const verificationOutcomeSchema = z.enum([
  "pending",
  "still_open",
  "reopened",
  "resolved",
  "inconclusive"
]);

export const findingEvidenceReferenceSchema = z
  .object({
    id: z.string().uuid(),
    kind: z.string().min(1),
    stable_location: z.string().min(1),
    hash: sha256Schema.optional()
  })
  .strict();

export const findingOccurrenceSchema = z
  .object({
    id: z.string().uuid(),
    scan_id: z.string().uuid(),
    finding_id: z.string().uuid().nullable(),
    verification_run_id: z.string().uuid().nullable(),
    rule_id: ruleIdSchema,
    fingerprint: sha256Schema,
    stable_identity: sha256Schema,
    category: categorySchema,
    presence: z.enum(["present", "absent", "inconclusive"]),
    evidence_refs: z.array(findingEvidenceReferenceSchema),
    observed_at: z.string().datetime({ offset: true })
  })
  .strict();

export const findingVerificationRunSchema = z
  .object({
    id: z.string().uuid(),
    source_finding_id: z.string().uuid(),
    source_scan_id: z.string().uuid(),
    verification_scan_id: z.string().uuid(),
    rule_id: ruleIdSchema,
    rule_version: semanticVersionSchema,
    fingerprint: sha256Schema,
    stable_identity: sha256Schema,
    category: categorySchema,
    scope: z.enum(["public_url", "repository"]),
    engine: z
      .object({
        name: z.string().min(1),
        version: semanticVersionSchema
      })
      .strict(),
    verifier_version: semanticVersionSchema,
    status: verificationRunStatusSchema,
    outcome: verificationOutcomeSchema,
    before_evidence_refs: z.array(findingEvidenceReferenceSchema),
    after_evidence_refs: z.array(findingEvidenceReferenceSchema),
    requested_at: z.string().datetime({ offset: true }),
    completed_at: z.string().datetime({ offset: true }).nullable(),
    passed_at: z.string().datetime({ offset: true }).nullable()
  })
  .strict();

export const findingLifecycleSchema = z
  .object({
    current_state: findingStateSchema,
    latest_verification: findingVerificationRunSchema.nullable(),
    occurrences: z.array(findingOccurrenceSchema)
  })
  .strict();

export const findingDetailSchema = findingApiSchema
  .extend({ lifecycle: findingLifecycleSchema })
  .strict();

export const findingPageSchema = z
  .object({
    data: z.array(findingDetailSchema),
    next_cursor: z.string().nullable()
  })
  .strict();

export type FindingEvidence = z.infer<typeof findingEvidenceSchema>;
export type Finding = z.infer<typeof findingSchema>;
export type RawFinding = z.infer<typeof rawFindingSchema>;
export type EngineResult = z.infer<typeof engineResultSchema>;
export type CoverageState = z.infer<typeof coverageStateSchema>;
export type FindingApi = z.infer<typeof findingApiSchema>;
export type FindingEvidenceReference = z.infer<
  typeof findingEvidenceReferenceSchema
>;
export type FindingOccurrence = z.infer<typeof findingOccurrenceSchema>;
export type FindingVerificationRun = z.infer<
  typeof findingVerificationRunSchema
>;
export type FindingLifecycle = z.infer<typeof findingLifecycleSchema>;
export type FindingDetail = z.infer<typeof findingDetailSchema>;
