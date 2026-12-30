import {
  completeScanPageSchema,
  completeScanSchema,
  findingDetailSchema,
  findingPageSchema,
  findingVerificationStartSchema,
  fixPromptSchema,
  projectSchema,
  type CompleteScan,
  type FindingDetail,
  type FindingVerificationStart,
  type FixPrompt,
  type Locale,
  type Project
} from "@vybentis/contracts";
import { z } from "zod";

const projectPageSchema = z
  .object({
    data: z.array(projectSchema),
    next_cursor: z.string().nullable()
  })
  .passthrough();

export type VybentisApiErrorDetails = Readonly<{
  status?: number;
  /** Server supplied, credential free guidance for the agent. */
  message?: string;
  requestId?: string;
  retryAfterSeconds?: number;
}>;

export class VybentisApiError extends Error {
  readonly status: number | undefined;
  readonly serverMessage: string | undefined;
  readonly requestId: string | undefined;
  readonly retryAfterSeconds: number | undefined;

  constructor(
    readonly code: string,
    details: VybentisApiErrorDetails = {}
  ) {
    super(code);
    this.name = "VybentisApiError";
    this.status = details.status;
    this.serverMessage = details.message;
    this.requestId = details.requestId;
    this.retryAfterSeconds = details.retryAfterSeconds;
  }
}

const apiErrorBodySchema = z
  .object({
    error: z
      .object({
        code: z.string().regex(/^[a-z0-9_]{1,80}$/),
        message: z.string().max(500).optional(),
        request_id: z.string().max(100).optional(),
        details: z
          .object({
            retry_after_seconds: z.number().int().min(0).max(31_622_400)
          })
          .partial()
          .passthrough()
          .optional()
      })
      .passthrough()
  })
  .passthrough();

function retryAfterSeconds(
  header: string | null,
  bodyValue: number | undefined
): number | undefined {
  if (bodyValue !== undefined) return bodyValue;
  if (header === null || !/^\d{1,9}$/.test(header.trim())) return undefined;
  return Number(header.trim());
}

export type FindingListFilters = Readonly<
  Partial<Pick<FindingDetail, "severity" | "state" | "category">> & {
    cursor?: string;
    limit?: number;
  }
>;

export type FindingPage = z.infer<typeof findingPageSchema>;

export interface VybentisApiClient {
  /** Returns a client that declares the calling MCP tool to the API audit log. */
  forTool?(tool: string): VybentisApiClient;
  listProjects(): Promise<readonly Project[]>;
  listProjectScans(projectId: string): Promise<readonly CompleteScan[]>;
  startScan(input: {
    projectId: string;
    url: string;
    locale: Locale;
    targetAuthorizationConfirmed: true;
    idempotencyKey: string;
  }): Promise<CompleteScan>;
  getScan(scanId: string): Promise<CompleteScan>;
  listFindings(
    scanId: string,
    filters?: FindingListFilters
  ): Promise<FindingPage>;
  getFinding(findingId: string): Promise<FindingDetail>;
  getFixPrompt(findingId: string, locale: Locale): Promise<FixPrompt>;
  startVerification(input: {
    findingId: string;
    locale: Locale;
    targetAuthorizationConfirmed: true;
    idempotencyKey: string;
  }): Promise<FindingVerificationStart>;
  getReportMarkdown(scanId: string): Promise<string>;
}

/**
 * The access token must not leave the machine over an unencrypted connection,
 * and the address must not contain credentials of its own.
 */
export function isAllowedApiUrl(url: URL): boolean {
  if (url.username || url.password) return false;
  return (
    url.protocol === "https:" ||
    (url.protocol === "http:" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))
  );
}

export class HttpVybentisApiClient implements VybentisApiClient {
  constructor(
    private readonly options: Readonly<{
      baseUrl: string;
      accessToken: string;
      organizationId: string;
      fetch?: typeof fetch;
      toolName?: string;
    }>
  ) {}

  forTool(tool: string): VybentisApiClient {
    return new HttpVybentisApiClient({ ...this.options, toolName: tool });
  }

  private async request(
    path: string,
    init: Readonly<{
      method?: "GET" | "POST";
      body?: unknown;
      idempotencyKey?: string;
      contentType?: "json" | "text";
      organization?: boolean;
    }> = {}
  ): Promise<unknown> {
    const base = URL.canParse(this.options.baseUrl)
      ? new URL(this.options.baseUrl)
      : null;
    if (!base || !isAllowedApiUrl(base)) {
      throw new VybentisApiError("api_configuration_invalid");
    }
    const url = new URL(path, `${base.toString().replace(/\/$/, "")}/`);
    if (url.origin !== base.origin) {
      throw new VybentisApiError("api_configuration_invalid");
    }
    const headers = new Headers({
      Authorization: `Bearer ${this.options.accessToken}`,
      Accept: init.contentType === "text" ? "text/markdown" : "application/json"
    });
    if (init.organization !== false) {
      headers.set("X-Vybentis-Organization-Id", this.options.organizationId);
    }
    if (init.body !== undefined)
      headers.set("Content-Type", "application/json");
    if (init.idempotencyKey) {
      headers.set("Idempotency-Key", init.idempotencyKey);
    }
    if (this.options.toolName) {
      headers.set("X-Vybentis-Mcp-Tool", this.options.toolName);
    }
    let response: Response;
    try {
      response = await (this.options.fetch ?? fetch)(url, {
        method: init.method ?? "GET",
        headers,
        redirect: "manual",
        cache: "no-store",
        signal: AbortSignal.timeout(15_000),
        ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) })
      });
    } catch {
      throw new VybentisApiError("api_unavailable");
    }
    const declared = Number(response.headers.get("content-length") ?? 0);
    if (declared > 2_000_000) {
      throw new VybentisApiError("api_response_too_large");
    }
    const raw = await response.text();
    if (new TextEncoder().encode(raw).byteLength > 2_000_000) {
      throw new VybentisApiError("api_response_too_large");
    }
    if (!response.ok) {
      let body: z.infer<typeof apiErrorBodySchema> | undefined;
      try {
        const parsed = apiErrorBodySchema.safeParse(JSON.parse(raw));
        body = parsed.success ? parsed.data : undefined;
      } catch {
        body = undefined;
      }
      const retryAfter = retryAfterSeconds(
        response.headers.get("retry-after"),
        body?.error.details?.retry_after_seconds
      );
      throw new VybentisApiError(
        body?.error.code ?? `api_http_${response.status}`,
        {
          status: response.status,
          ...(body?.error.message ? { message: body.error.message } : {}),
          ...(body?.error.request_id
            ? { requestId: body.error.request_id }
            : {}),
          ...(retryAfter !== undefined ? { retryAfterSeconds: retryAfter } : {})
        }
      );
    }
    if (init.contentType === "text") return raw;
    try {
      return JSON.parse(raw) as unknown;
    } catch {
      throw new VybentisApiError("api_response_invalid");
    }
  }

  async listProjects() {
    return projectPageSchema.parse(await this.request("v1/projects")).data;
  }

  async listProjectScans(projectId: string) {
    return completeScanPageSchema.parse(
      await this.request(`v1/projects/${encodeURIComponent(projectId)}/scans`)
    ).data;
  }

  async startScan(input: {
    projectId: string;
    url: string;
    locale: Locale;
    targetAuthorizationConfirmed: true;
    idempotencyKey: string;
  }) {
    return completeScanSchema.parse(
      await this.request(
        `v1/projects/${encodeURIComponent(input.projectId)}/scans`,
        {
          method: "POST",
          body: {
            url: input.url,
            locale: input.locale,
            target_authorization_confirmed: input.targetAuthorizationConfirmed
          },
          idempotencyKey: input.idempotencyKey
        }
      )
    );
  }

  async getScan(scanId: string) {
    return completeScanSchema.parse(
      await this.request(`v1/scans/${encodeURIComponent(scanId)}`)
    );
  }

  async listFindings(scanId: string, filters: FindingListFilters = {}) {
    const query = new URLSearchParams();
    if (filters.severity) query.set("severity", filters.severity);
    if (filters.state) query.set("state", filters.state);
    if (filters.category) query.set("category", filters.category);
    if (filters.cursor) query.set("cursor", filters.cursor);
    if (filters.limit !== undefined) query.set("limit", String(filters.limit));
    const suffix = query.size > 0 ? `?${query.toString()}` : "";
    const page = findingPageSchema.parse(
      await this.request(
        `v1/scans/${encodeURIComponent(scanId)}/findings${suffix}`
      )
    );
    return {
      data: page.data.filter(
        (finding) =>
          (!filters.severity || finding.severity === filters.severity) &&
          (!filters.state || finding.state === filters.state) &&
          (!filters.category || finding.category === filters.category)
      ),
      next_cursor: page.next_cursor
    };
  }

  async getFinding(findingId: string) {
    return findingDetailSchema.parse(
      await this.request(`v1/findings/${encodeURIComponent(findingId)}`)
    );
  }

  async getFixPrompt(findingId: string, locale: Locale) {
    return fixPromptSchema.parse(
      await this.request(
        `v1/findings/${encodeURIComponent(findingId)}/fix-prompt`,
        { method: "POST", body: { locale } }
      )
    );
  }

  async startVerification(input: {
    findingId: string;
    locale: Locale;
    targetAuthorizationConfirmed: true;
    idempotencyKey: string;
  }) {
    return findingVerificationStartSchema.parse(
      await this.request(
        `v1/findings/${encodeURIComponent(input.findingId)}/verify`,
        {
          method: "POST",
          body: {
            locale: input.locale,
            target_authorization_confirmed: input.targetAuthorizationConfirmed
          },
          idempotencyKey: input.idempotencyKey
        }
      )
    );
  }

  async getReportMarkdown(scanId: string) {
    return z
      .string()
      .parse(
        await this.request(
          `v1/scans/${encodeURIComponent(scanId)}/reports/markdown`,
          { contentType: "text" }
        )
      );
  }
}
