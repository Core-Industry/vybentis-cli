import { z } from "zod";

export const ruleIdSchema = z
  .string()
  .regex(/^[A-Z][A-Z0-9]*_[A-Z][A-Z0-9]*_\d{3}$/);
export const semanticVersionSchema = z.string().regex(/^\d+\.\d+\.\d+$/);

export const categorySchema = z.enum([
  "security",
  "privacy",
  "reliability",
  "seo",
  "ai_readiness",
  "accessibility",
  "performance",
  "code_quality"
]);

export const severitySchema = z.enum([
  "info",
  "low",
  "medium",
  "high",
  "critical"
]);
export const confidenceSchema = z.enum(["low", "medium", "high", "confirmed"]);

export const scanScopeSchema = z.enum([
  "public_url",
  "repository",
  "platform",
  "verified",
  "authorized_active",
  "repository_and_runtime"
]);

const localizedTextSchema = z
  .object({
    en: z.string().trim().min(1),
    de: z.string().trim().min(1)
  })
  .strict();

export const ruleMetadataSchema = z
  .object({
    id: ruleIdSchema,
    version: semanticVersionSchema,
    category: categorySchema,
    severity: severitySchema,
    defaultConfidence: confidenceSchema,
    scopes: z.array(scanScopeSchema).min(1),
    title: localizedTextSchema,
    description: localizedTextSchema,
    impact: localizedTextSchema,
    remediation: localizedTextSchema,
    verification: z.array(localizedTextSchema).min(1),
    standards: z.array(z.string().min(1)),
    evidenceKinds: z.array(z.string().min(1)).min(1)
  })
  .strict();

export type RuleId = z.infer<typeof ruleIdSchema>;
export type RuleMetadata = z.infer<typeof ruleMetadataSchema>;
export type Category = z.infer<typeof categorySchema>;
export type Severity = z.infer<typeof severitySchema>;
export type Confidence = z.infer<typeof confidenceSchema>;
export type ScanScope = z.infer<typeof scanScopeSchema>;
