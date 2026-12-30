import { z } from "zod";

const GITHUB_REPOSITORY_COMPONENT_PATTERN = /^[A-Za-z0-9_.-]+$/;

const githubRepositoryComponentSchema = z
  .string()
  .min(1)
  .max(100)
  .regex(GITHUB_REPOSITORY_COMPONENT_PATTERN);

export const repositoryProvenanceApiSchema = z
  .object({
    provider: z.literal("github"),
    owner: githubRepositoryComponentSchema,
    name: githubRepositoryComponentSchema,
    requested_ref: z.string().min(1).max(255),
    commit_sha: z.string().regex(/^[0-9a-f]{40}$/)
  })
  .strict();
