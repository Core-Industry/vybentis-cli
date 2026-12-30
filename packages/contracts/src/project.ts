import { z } from "zod";

export const projectSchema = z
  .object({
    id: z.string().uuid(),
    organization_id: z.string().uuid(),
    name: z.string().min(1).max(100),
    created_at: z.string().datetime({ offset: true })
  })
  .strict();

export type Project = z.infer<typeof projectSchema>;
