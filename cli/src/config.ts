import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

import { categorySchema, severitySchema } from "@vybentis/contracts";
import { normalizePublicScanEntryUrl } from "@vybentis/scanner-core";
import { parse } from "yaml";
import { z } from "zod";

const repositoryPatternSchema = z
  .string()
  .min(1)
  .max(300)
  .refine(
    (value) =>
      !value.startsWith("/") &&
      !value.includes("\\") &&
      !value.split("/").includes(".."),
    "Repository patterns must be relative and cannot traverse parents"
  );

const ruleIdSchema = z
  .string()
  .min(3)
  .max(120)
  .regex(
    /^[A-Z][A-Z0-9_]+$/,
    "Rule identifiers must use canonical uppercase IDs"
  );

const ruleSelectionSchema = z
  .array(ruleIdSchema)
  .max(500)
  .refine(
    (values) => new Set(values).size === values.length,
    "Rule identifiers must be unique"
  );

const targetUrlSchema = z
  .string()
  .min(1)
  .max(2048)
  .transform((value, context) => {
    try {
      return normalizePublicScanEntryUrl(value).toString();
    } catch {
      context.addIssue({
        code: "custom",
        message:
          "Target URL must use HTTP or HTTPS without credentials, query parameters or a nonstandard port"
      });
      return z.NEVER;
    }
  });

export const cliConfigSchema = z
  .object({
    version: z.literal(1),
    project: z.string().min(1).max(100).optional(),
    profile: z.literal("complete").default("complete"),
    include_rules: ruleSelectionSchema.default([]),
    exclude_rules: ruleSelectionSchema.default([]),
    targets: z.object({ url: targetUrlSchema.optional() }).strict().optional(),
    repository: z
      .object({
        include: z.array(repositoryPatternSchema).max(200).default([]),
        exclude: z.array(repositoryPatternSchema).max(200).default([])
      })
      .strict()
      .optional(),
    policy: z
      .object({
        fail_on: severitySchema.default("high"),
        require_categories: z
          .array(categorySchema)
          .max(categorySchema.options.length)
          .refine(
            (values) => new Set(values).size === values.length,
            "Required categories must be unique"
          )
          .default([])
      })
      .strict()
      .default({ fail_on: "high", require_categories: [] }),
    privacy: z
      .object({ upload_source: z.literal(false).default(false) })
      .strict()
      .optional()
  })
  .strict();

export type CliConfig = z.infer<typeof cliConfigSchema>;

export async function loadCliConfig(root: string): Promise<CliConfig> {
  const path = resolve(root, ".vybentis.yml");
  try {
    return cliConfigSchema.parse(parse(await readFile(path, "utf8")));
  } catch (error) {
    if (
      error instanceof Error &&
      "code" in error &&
      (error as NodeJS.ErrnoException).code === "ENOENT"
    ) {
      return cliConfigSchema.parse({ version: 1 });
    }
    throw new Error("vybentis_config_invalid", { cause: error });
  }
}

export const initialConfig = `version: 1
profile: complete
include_rules: []
exclude_rules: []
repository:
  include:
    - src/**
    - supabase/**
    - firebase.json
  exclude:
    - dist/**
    - .next/**
policy:
  fail_on: high
  require_categories: []
privacy:
  upload_source: false
`;
