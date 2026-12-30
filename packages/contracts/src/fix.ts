import { z } from "zod";

import { findingVerificationRunSchema } from "./finding.js";
import { completeScanSchema } from "./scan.js";

export const fixPromptSchema = z
  .object({
    finding_id: z.string().uuid(),
    rule_id: z.string(),
    prompt: z.string().min(1).max(12_000),
    verification: z.array(z.string().min(1)).min(1),
    generated_by: z.enum(["deterministic", "mistral", "qwen"])
  })
  .strict();

export const findingVerificationStartSchema = z
  .object({
    scan: completeScanSchema,
    verification: findingVerificationRunSchema
  })
  .strict();

export type FixPrompt = z.infer<typeof fixPromptSchema>;
export type FindingVerificationStart = z.infer<
  typeof findingVerificationStartSchema
>;
