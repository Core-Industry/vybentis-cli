import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { z } from "zod";

import { HttpVybentisApiClient, isAllowedApiUrl } from "./api-client.js";
import { createVybentisMcpServer } from "./mcp.js";

const stdioEnvironmentSchema = z
  .object({
    VYBENTIS_API_URL: z
      .string()
      .url()
      .refine(
        (value) => URL.canParse(value) && isAllowedApiUrl(new URL(value)),
        "VYBENTIS_API_URL must use https and must not contain a username or password"
      ),
    VYBENTIS_ACCESS_TOKEN: z.string().min(20),
    VYBENTIS_ORGANIZATION_ID: z.string().uuid()
  })
  .passthrough();

export function startMcpStdio(rawEnvironment: NodeJS.ProcessEnv = process.env) {
  const environment = stdioEnvironmentSchema.parse(rawEnvironment);
  return serveStdio(() =>
    createVybentisMcpServer(
      new HttpVybentisApiClient({
        baseUrl: environment.VYBENTIS_API_URL,
        accessToken: environment.VYBENTIS_ACCESS_TOKEN,
        organizationId: environment.VYBENTIS_ORGANIZATION_ID
      })
    )
  );
}
