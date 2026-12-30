import { readFile } from "node:fs/promises";

import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import type {
  CompleteScan,
  FindingApi,
  FindingDetail,
  FindingEvidenceReference,
  FindingVerificationRun,
  FindingVerificationStart,
  FixPrompt,
  Project
} from "@vybentis/contracts";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import type { VybentisApiClient } from "../src/api-client.js";
import { HttpVybentisApiClient } from "../src/api-client.js";
import { createVybentisMcpServer } from "../src/mcp.js";
import { startMcpStdio } from "../src/stdio-service.js";

const ids = {
  organization: "10000000-0000-4000-8000-000000000001",
  project: "10000000-0000-4000-8000-000000000002",
  entitlement: "10000000-0000-4000-8000-000000000003",
  scan: "10000000-0000-4000-8000-000000000004",
  finding: "10000000-0000-4000-8000-000000000005",
  verificationScan: "10000000-0000-4000-8000-000000000006",
  verificationRun: "10000000-0000-4000-8000-000000000007",
  occurrence: "10000000-0000-4000-8000-000000000008",
  evidence: "10000000-0000-4000-8000-000000000009"
} as const;

type JsonSchema = {
  $ref?: string;
  type?: string | string[];
  required?: string[];
  properties?: Record<string, JsonSchema>;
  items?: JsonSchema;
  enum?: unknown[];
  const?: unknown;
  default?: unknown;
  minLength?: number;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  format?: string;
  additionalProperties?: boolean | JsonSchema;
  allOf?: JsonSchema[];
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
};

type McpManifest = {
  schema_version: string;
  $defs: Record<string, JsonSchema>;
  tools: Array<{
    name: string;
    effect: "read" | "write";
    input_schema: JsonSchema;
    output_schema: JsonSchema;
  }>;
};

function resolveSchema(schema: JsonSchema, manifest: McpManifest): JsonSchema {
  if (!schema.$ref) return schema;
  const prefix = "#/$defs/";
  if (!schema.$ref.startsWith(prefix)) {
    throw new Error(`Unsupported schema reference: ${schema.$ref}`);
  }
  const resolved = manifest.$defs[schema.$ref.slice(prefix.length)];
  if (!resolved) throw new Error(`Unknown schema reference: ${schema.$ref}`);
  return resolveSchema(resolved, manifest);
}

function schemaVariants(
  schema: JsonSchema,
  manifest: McpManifest
): JsonSchema[] {
  const resolved = resolveSchema(schema, manifest);
  const variants = resolved.anyOf ?? resolved.oneOf;
  if (variants) {
    return variants.flatMap((variant) => schemaVariants(variant, manifest));
  }
  if (Array.isArray(resolved.type)) {
    return resolved.type.map((type) =>
      type === "null" ? { type } : { ...resolved, type }
    );
  }
  return [resolved];
}

function schemaTypes(schema: JsonSchema, manifest: McpManifest): string[] {
  const resolved = resolveSchema(schema, manifest);
  if (resolved.allOf) {
    return [
      ...new Set(resolved.allOf.flatMap((part) => schemaTypes(part, manifest)))
    ].sort();
  }
  return [
    ...new Set(
      schemaVariants(resolved, manifest).flatMap((variant) =>
        typeof variant.type === "string" ? [variant.type] : []
      )
    )
  ].sort();
}

function expectSchemaCore(
  runtimeSchema: JsonSchema,
  publishedSchema: JsonSchema,
  manifest: McpManifest,
  options: Readonly<{ exactObjectKeys: boolean }>,
  path = "schema"
): void {
  const runtime = resolveSchema(runtimeSchema, manifest);
  const published = resolveSchema(publishedSchema, manifest);

  if (published.allOf) {
    for (const [index, part] of published.allOf.entries()) {
      expectSchemaCore(
        runtime,
        part,
        manifest,
        options,
        `${path}.allOf[${index}]`
      );
    }
    return;
  }

  const runtimeVariants = schemaVariants(runtime, manifest);
  const publishedVariants = schemaVariants(published, manifest);
  const publishedTypes = schemaTypes(published, manifest);
  if (publishedTypes.length > 0) {
    expect(schemaTypes(runtime, manifest), `${path} types`).toEqual(
      publishedTypes
    );
  }

  if (runtimeVariants.length > 1 || publishedVariants.length > 1) {
    for (const publishedVariant of publishedVariants) {
      const publishedType = schemaTypes(publishedVariant, manifest)[0];
      const runtimeVariant = runtimeVariants.find(
        (candidate) => schemaTypes(candidate, manifest)[0] === publishedType
      );
      expect(runtimeVariant, `${path} variant ${publishedType}`).toBeDefined();
      if (runtimeVariant) {
        expectSchemaCore(
          runtimeVariant,
          publishedVariant,
          manifest,
          options,
          `${path}<${publishedType}>`
        );
      }
    }
    return;
  }

  for (const keyword of [
    "enum",
    "const",
    "default",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "format"
  ] as const) {
    if (published[keyword] !== undefined) {
      expect(runtime[keyword], `${path}.${keyword}`).toEqual(
        published[keyword]
      );
    }
  }

  if (published.type === "object") {
    const runtimeProperties = runtime.properties ?? {};
    const publishedProperties = published.properties ?? {};
    const runtimeKeys = Object.keys(runtimeProperties).sort();
    const publishedKeys = Object.keys(publishedProperties).sort();
    if (options.exactObjectKeys) {
      expect(runtimeKeys, `${path} properties`).toEqual(publishedKeys);
      expect([...(runtime.required ?? [])].sort(), `${path} required`).toEqual(
        [...(published.required ?? [])].sort()
      );
    } else {
      expect(runtimeKeys, `${path} properties`).toEqual(
        expect.arrayContaining(publishedKeys)
      );
      expect(runtime.required ?? [], `${path} required`).toEqual(
        expect.arrayContaining(published.required ?? [])
      );
    }
    if (published.additionalProperties === false) {
      expect(runtime.additionalProperties, `${path}.additionalProperties`).toBe(
        false
      );
    }
    for (const key of publishedKeys) {
      const runtimeProperty = runtimeProperties[key];
      const publishedProperty = publishedProperties[key];
      expect(runtimeProperty, `${path}.${key}`).toBeDefined();
      if (runtimeProperty && publishedProperty) {
        expectSchemaCore(
          runtimeProperty,
          publishedProperty,
          manifest,
          options,
          `${path}.${key}`
        );
      }
    }
  }

  if (published.type === "array" && published.items) {
    expect(runtime.items, `${path}.items`).toBeDefined();
    if (runtime.items) {
      expectSchemaCore(
        runtime.items,
        published.items,
        manifest,
        options,
        `${path}[]`
      );
    }
  }
}

const project: Project = {
  id: ids.project,
  organization_id: ids.organization,
  name: "Production app",
  created_at: "2026-08-23T12:00:00.000Z"
};

const finding: FindingApi = {
  id: ids.finding,
  fingerprint: `sha256:${"a".repeat(64)}`,
  scan_id: ids.scan,
  project_id: ids.project,
  rule_id: "SEC_SECRET_001",
  rule_version: "1.0.0",
  engine: { name: "vybentis-rules", version: "1.0.0" },
  category: "security",
  severity: "critical",
  confidence: "high",
  state: "open",
  title: "Credential pattern detected",
  evidence: [
    {
      kind: "source_file",
      asset_identity: "repository",
      location: "src/config.ts:9",
      stable_location: "src/config.ts",
      excerpt: "[REDACTED]",
      observed_at: "2026-08-23T12:01:00.000Z"
    }
  ],
  remediation: {
    summary: "Remove the credential and rotate it.",
    verification: ["Run the secret scanner again."]
  },
  standards: ["CWE-798"],
  first_seen_at: "2026-08-23T12:01:00.000Z",
  last_seen_at: "2026-08-23T12:01:00.000Z"
};

const evidenceReference: FindingEvidenceReference = {
  id: ids.evidence,
  kind: "source_file",
  stable_location: "src/config.ts"
};

const verificationRun: FindingVerificationRun = {
  id: ids.verificationRun,
  source_finding_id: ids.finding,
  source_scan_id: ids.scan,
  verification_scan_id: ids.verificationScan,
  rule_id: finding.rule_id,
  rule_version: finding.rule_version,
  fingerprint: finding.fingerprint,
  stable_identity: `sha256:${"b".repeat(64)}`,
  category: finding.category,
  scope: "repository",
  engine: finding.engine,
  verifier_version: "1.0.0",
  status: "queued",
  outcome: "pending",
  before_evidence_refs: [evidenceReference],
  after_evidence_refs: [],
  requested_at: "2026-08-23T12:03:00.000Z",
  completed_at: null,
  passed_at: null
};

const findingDetail: FindingDetail = {
  ...finding,
  lifecycle: {
    current_state: finding.state,
    latest_verification: verificationRun,
    occurrences: [
      {
        id: ids.occurrence,
        scan_id: ids.scan,
        finding_id: ids.finding,
        verification_run_id: null,
        rule_id: finding.rule_id,
        fingerprint: finding.fingerprint,
        stable_identity: verificationRun.stable_identity,
        category: finding.category,
        presence: "present",
        evidence_refs: [evidenceReference],
        observed_at: finding.last_seen_at
      }
    ]
  }
};

const completeCoverage = [
  { category: "security", state: "completed" },
  { category: "privacy", state: "completed" },
  { category: "reliability", state: "completed" },
  { category: "seo", state: "completed" },
  { category: "ai_readiness", state: "completed" },
  { category: "accessibility", state: "completed" },
  { category: "performance", state: "completed" },
  { category: "code_quality", state: "completed" }
] as const;

const completeScores = {
  policy_version: "2.0.0",
  status: "complete",
  overall: 90,
  eligible_weight: 100,
  applicable_weight: 100,
  categories: [
    { category: "security", coverage: "completed", weight: 35, score: 70 },
    { category: "privacy", coverage: "completed", weight: 5, score: 100 },
    {
      category: "reliability",
      coverage: "completed",
      weight: 7.5,
      score: 100
    },
    { category: "seo", coverage: "completed", weight: 15, score: 100 },
    {
      category: "ai_readiness",
      coverage: "completed",
      weight: 10,
      score: 100
    },
    {
      category: "accessibility",
      coverage: "completed",
      weight: 10,
      score: 100
    },
    {
      category: "performance",
      coverage: "completed",
      weight: 7.5,
      score: 100
    },
    {
      category: "code_quality",
      coverage: "completed",
      weight: 10,
      score: 100
    }
  ]
} as const;

const scan: CompleteScan = {
  id: ids.scan,
  project_id: ids.project,
  entitlement_id: ids.entitlement,
  profile: "complete",
  target: "https://example.com/",
  state: "completed",
  launch_gate: "review",
  launch_gate_decision: {
    gate: "review",
    blocker_rule_ids: [],
    review_rule_ids: [finding.rule_id],
    coverage_complete: true
  },
  coverage: [...completeCoverage],
  checks: [],
  findings: [finding],
  rule_pack_version: "1.0.0",
  scoring_policy_version: "2.0.0",
  scores: { ...completeScores, categories: [...completeScores.categories] },
  is_rescan: false,
  created_at: "2026-08-23T12:00:00.000Z",
  completed_at: "2026-08-23T12:02:00.000Z"
};

const verificationScan: CompleteScan = {
  ...scan,
  id: ids.verificationScan,
  state: "queued",
  launch_gate: "review",
  launch_gate_decision: {
    gate: "review",
    blocker_rule_ids: [],
    review_rule_ids: [],
    coverage_complete: false
  },
  coverage: [],
  findings: [],
  scores: null,
  is_rescan: true,
  created_at: "2026-08-23T12:03:00.000Z",
  completed_at: null
};

const verificationStart: FindingVerificationStart = {
  scan: verificationScan,
  verification: verificationRun
};

class MemoryApi implements VybentisApiClient {
  readonly startScanCalls: Array<Record<string, unknown>> = [];
  readonly verificationCalls: Array<Record<string, unknown>> = [];
  readonly findingListCalls: Array<Record<string, unknown>> = [];

  async listProjects() {
    return [project];
  }
  async listProjectScans() {
    return [scan];
  }
  async startScan(input: {
    projectId: string;
    url: string;
    locale: "en" | "de";
    targetAuthorizationConfirmed: true;
    idempotencyKey: string;
  }) {
    this.startScanCalls.push(input);
    return scan;
  }
  async getScan() {
    return scan;
  }
  async listFindings(
    scanId: string,
    filters: Readonly<
      Partial<Pick<FindingDetail, "severity" | "state" | "category">> & {
        cursor?: string;
        limit?: number;
      }
    > = {}
  ) {
    this.findingListCalls.push({ scanId, ...filters });
    return {
      data: [findingDetail]
        .filter(
          (item) =>
            (!filters.severity || item.severity === filters.severity) &&
            (!filters.state || item.state === filters.state) &&
            (!filters.category || item.category === filters.category)
        )
        .slice(0, filters.limit ?? 50),
      next_cursor: filters.cursor ? null : "finding-page-2"
    };
  }
  async getFinding() {
    return findingDetail;
  }
  async getFixPrompt(): Promise<FixPrompt> {
    return {
      finding_id: ids.finding,
      rule_id: finding.rule_id,
      prompt:
        "Remove the credential reference from src/config.ts and load it from the runtime environment.",
      verification: ["Run the secret scanner again."],
      generated_by: "deterministic"
    };
  }
  async startVerification(input: {
    findingId: string;
    locale: "en" | "de";
    targetAuthorizationConfirmed: true;
    idempotencyKey: string;
  }) {
    this.verificationCalls.push(input);
    return verificationStart;
  }
  async getReportMarkdown() {
    return "# Vybentis report\n\nLaunch gate: blocked\n";
  }
}

describe("Vybentis MCP protocol", () => {
  let api: MemoryApi;
  let client: Client;
  let server: ReturnType<typeof createVybentisMcpServer>;

  beforeEach(async () => {
    api = new MemoryApi();
    server = createVybentisMcpServer(api);
    client = new Client({ name: "mcp-test", version: "1.0.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport)
    ]);
  });

  afterEach(async () => {
    await Promise.all([client.close(), server.close()]);
  });

  it("publishes the documented bounded tool surface", async () => {
    const response = await client.listTools();
    expect(response.tools.map((tool) => tool.name)).toEqual([
      "vybentis_projects_list",
      "vybentis_scan_start",
      "vybentis_scan_get",
      "vybentis_findings_list",
      "vybentis_finding_get",
      "vybentis_fix_prompt_get",
      "vybentis_verification_start",
      "vybentis_report_get"
    ]);
    const mutating = response.tools.filter(
      (tool) => tool.annotations?.destructiveHint
    );
    expect(mutating.map((tool) => tool.name)).toEqual([
      "vybentis_scan_start",
      "vybentis_verification_start"
    ]);
    for (const tool of mutating) {
      expect(tool.inputSchema.required).toContain("idempotency_key");
      expect(tool.inputSchema.required).toContain(
        "target_authorization_confirmed"
      );
      expect(
        tool.inputSchema.properties?.target_authorization_confirmed
      ).toMatchObject({ type: "boolean", const: true });
    }
    expect(
      response.tools.find(({ name }) => name === "vybentis_finding_get")
        ?.outputSchema
    ).toMatchObject({
      required: expect.arrayContaining(["lifecycle"]),
      properties: {
        lifecycle: {
          required: expect.arrayContaining([
            "current_state",
            "latest_verification",
            "occurrences"
          ])
        }
      }
    });
    expect(
      response.tools.find(({ name }) => name === "vybentis_verification_start")
        ?.outputSchema
    ).toMatchObject({
      required: expect.arrayContaining(["scan", "verification"]),
      properties: {
        verification: {
          required: expect.arrayContaining([
            "rule_version",
            "stable_identity",
            "scope",
            "verifier_version"
          ])
        }
      }
    });

    const manifest = JSON.parse(
      await readFile(
        new URL("../../../specs/mcp-tools.json", import.meta.url),
        "utf8"
      )
    ) as McpManifest;
    expect(manifest.schema_version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(manifest.tools.map(({ name }) => name)).toEqual(
      response.tools.map(({ name }) => name)
    );
    const runtimeTools = new Map(
      response.tools.map((tool) => [tool.name, tool])
    );
    for (const publishedTool of manifest.tools) {
      const runtimeTool = runtimeTools.get(publishedTool.name);
      expect(runtimeTool, publishedTool.name).toBeDefined();
      expect(
        runtimeTool?.outputSchema,
        `${publishedTool.name} output`
      ).toBeDefined();
      if (runtimeTool?.outputSchema) {
        expectSchemaCore(
          runtimeTool.inputSchema as JsonSchema,
          publishedTool.input_schema,
          manifest,
          { exactObjectKeys: true },
          `${publishedTool.name}.input`
        );
        expectSchemaCore(
          runtimeTool.outputSchema as JsonSchema,
          publishedTool.output_schema,
          manifest,
          { exactObjectKeys: false },
          `${publishedTool.name}.output`
        );
      }
    }
    const manifestTools = new Map(
      manifest.tools.map(({ name, output_schema }) => [name, output_schema])
    );
    expect(manifestTools.get("vybentis_findings_list")?.$ref).toBe(
      "#/$defs/finding_page"
    );
    expect(manifestTools.get("vybentis_finding_get")?.$ref).toBe(
      "#/$defs/finding_detail"
    );
    expect(manifestTools.get("vybentis_verification_start")?.$ref).toBe(
      "#/$defs/finding_verification_start"
    );
    expect(manifest.$defs.finding_verification_run?.required).toEqual(
      expect.arrayContaining([
        "rule_version",
        "stable_identity",
        "scope",
        "verifier_version"
      ])
    );
  });

  it("validates real structured results for every documented tool", async () => {
    const calls = [
      { name: "vybentis_projects_list", arguments: {} },
      {
        name: "vybentis_scan_start",
        arguments: {
          project_id: ids.project,
          url: "https://example.com/",
          locale: "en",
          target_authorization_confirmed: true,
          idempotency_key: "schema-scan-0001"
        }
      },
      { name: "vybentis_scan_get", arguments: { scan_id: ids.scan } },
      { name: "vybentis_findings_list", arguments: { scan_id: ids.scan } },
      { name: "vybentis_finding_get", arguments: { finding_id: ids.finding } },
      {
        name: "vybentis_fix_prompt_get",
        arguments: { finding_id: ids.finding, locale: "en" }
      },
      {
        name: "vybentis_verification_start",
        arguments: {
          finding_id: ids.finding,
          locale: "en",
          target_authorization_confirmed: true,
          idempotency_key: "schema-verify-0001"
        }
      },
      { name: "vybentis_report_get", arguments: { scan_id: ids.scan } }
    ] as const;

    for (const call of calls) {
      const response = await client.callTool(call);
      expect(response.isError, call.name).not.toBe(true);
      expect(response.structuredContent, call.name).toBeDefined();
    }
  });

  it("preserves caller idempotency for entitlement consuming tools", async () => {
    await client.callTool({
      name: "vybentis_scan_start",
      arguments: {
        project_id: ids.project,
        url: "https://example.com/",
        locale: "de",
        target_authorization_confirmed: true,
        idempotency_key: "request-scan-0001"
      }
    });
    await client.callTool({
      name: "vybentis_verification_start",
      arguments: {
        finding_id: ids.finding,
        locale: "en",
        target_authorization_confirmed: true,
        idempotency_key: "request-verify-0001"
      }
    });
    expect(api.startScanCalls[0]?.idempotencyKey).toBe("request-scan-0001");
    expect(api.verificationCalls[0]?.idempotencyKey).toBe(
      "request-verify-0001"
    );
  });

  it("rejects entitlement consuming calls without caller idempotency", async () => {
    const response = await client.callTool({
      name: "vybentis_scan_start",
      arguments: {
        project_id: ids.project,
        url: "https://example.com/",
        locale: "en",
        target_authorization_confirmed: true
      }
    });

    expect(response.isError).toBe(true);
    expect(api.startScanCalls).toHaveLength(0);
  });

  it("requires an explicit literal target authorization confirmation", async () => {
    for (const targetAuthorizationConfirmed of [undefined, false, "true"]) {
      const scanArguments: Record<string, unknown> = {
        project_id: ids.project,
        url: "https://example.com/",
        locale: "en",
        idempotency_key: `authorization-scan-${String(targetAuthorizationConfirmed)}`
      };
      const verificationArguments: Record<string, unknown> = {
        finding_id: ids.finding,
        locale: "en",
        idempotency_key: `authorization-verify-${String(targetAuthorizationConfirmed)}`
      };
      if (targetAuthorizationConfirmed !== undefined) {
        scanArguments.target_authorization_confirmed =
          targetAuthorizationConfirmed;
        verificationArguments.target_authorization_confirmed =
          targetAuthorizationConfirmed;
      }

      const scanResponse = await client.callTool({
        name: "vybentis_scan_start",
        arguments: scanArguments
      });
      const verificationResponse = await client.callTool({
        name: "vybentis_verification_start",
        arguments: verificationArguments
      });

      expect(scanResponse.isError).toBe(true);
      expect(verificationResponse.isError).toBe(true);
    }

    expect(api.startScanCalls).toHaveLength(0);
    expect(api.verificationCalls).toHaveLength(0);
  });

  it("returns project gate state and applies finding filters", async () => {
    const projects = await client.callTool({
      name: "vybentis_projects_list",
      arguments: {}
    });
    const findings = await client.callTool({
      name: "vybentis_findings_list",
      arguments: { scan_id: ids.scan, severity: "low" }
    });

    expect(projects.structuredContent).toMatchObject({
      data: [
        {
          latest_scan: {
            launch_gate: "review",
            scoring_policy_version: "2.0.0",
            scores: { overall: 90 }
          }
        }
      ]
    });
    expect(findings.structuredContent).toMatchObject({ data: [] });
    expect(api.findingListCalls).toEqual([
      { scanId: ids.scan, severity: "low", limit: 50 }
    ]);
  });

  it("preserves the opaque finding cursor across MCP pages", async () => {
    const findings = await client.callTool({
      name: "vybentis_findings_list",
      arguments: {
        scan_id: ids.scan,
        cursor: "finding-page-2",
        limit: 25
      }
    });

    expect(findings.structuredContent).toMatchObject({
      data: [findingDetail],
      next_cursor: null
    });
    expect(api.findingListCalls).toEqual([
      { scanId: ids.scan, cursor: "finding-page-2", limit: 25 }
    ]);
  });

  it("returns a scoped fix without exposing a credential", async () => {
    const response = await client.callTool({
      name: "vybentis_fix_prompt_get",
      arguments: { finding_id: ids.finding, locale: "en" }
    });
    const text = JSON.stringify(response);
    expect(text).toContain("src/config.ts");
    expect(text).not.toContain("sk_live_");
    expect(text).not.toContain("secret-value");
  });

  it("serves scan and finding resources", async () => {
    const scanResource = await client.readResource({
      uri: `vybentis://scans/${ids.scan}/summary`
    });
    const findingResource = await client.readResource({
      uri: `vybentis://findings/${ids.finding}`
    });
    const projectResource = await client.readResource({
      uri: `vybentis://projects/${ids.project}/status`
    });
    const ruleResource = await client.readResource({
      uri: "vybentis://rules/SEC_SECRET_001"
    });
    const scanContent = scanResource.contents[0];
    const findingContent = findingResource.contents[0];
    const scanText =
      scanContent && "text" in scanContent ? scanContent.text : null;
    const findingText =
      findingContent && "text" in findingContent ? findingContent.text : null;
    expect(scanText && JSON.parse(scanText)).toMatchObject({
      launch_gate: "review",
      scores: { policy_version: "2.0.0", overall: 90 }
    });
    expect(findingText && JSON.parse(findingText)).toMatchObject({
      rule_id: finding.rule_id
    });
    expect(JSON.stringify(projectResource)).toContain(ids.project);
    expect(JSON.stringify(ruleResource)).toContain("SEC_SECRET_001");
  });

  it("publishes the four compact agent prompts", async () => {
    const response = await client.listPrompts();
    expect(response.prompts.map((prompt) => prompt.name)).toEqual([
      "fix_launch_blockers",
      "explain_scan_for_beginner",
      "prepare_security_review",
      "verify_recent_changes"
    ]);
  });
});

describe("MCP API address", () => {
  const environment = {
    VYBENTIS_ACCESS_TOKEN: "synthetic-token-for-tests-only",
    VYBENTIS_ORGANIZATION_ID: ids.organization
  };
  const client = (baseUrl: string, fetchImplementation: typeof fetch) =>
    new HttpVybentisApiClient({
      baseUrl,
      accessToken: environment.VYBENTIS_ACCESS_TOKEN,
      organizationId: ids.organization,
      fetch: fetchImplementation
    });

  it.each([
    "http://api.example.test",
    "http://127.0.0.1.example.test",
    "http://localhost.example.test",
    "http://localhost@api.example.test",
    "http://192.168.0.2",
    "ftp://localhost",
    "https://synthetic-user@api.example.test",
    "https://synthetic-user:synthetic-password@api.example.test",
    "http://:synthetic-password@localhost:8787",
    "https://synthetic-user:synthetic-password@"
  ])("never sends the access token to %s", async (baseUrl) => {
    let calls = 0;
    let startError = "";
    await expect(
      client(baseUrl, async () => {
        calls += 1;
        return Response.json({});
      }).listProjects()
    ).rejects.toMatchObject({ code: "api_configuration_invalid" });
    expect(calls).toBe(0);
    try {
      startMcpStdio({ ...environment, VYBENTIS_API_URL: baseUrl });
    } catch (error) {
      startError = String(error);
    }
    expect(startError).toContain("VYBENTIS_API_URL");
    expect(startError).not.toContain(baseUrl);
    expect(startError).not.toContain("synthetic");
  });

  it.each([
    "https://api.example.test",
    "http://localhost:8787",
    "http://127.0.0.1:8787",
    "http://[::1]:8787"
  ])("accepts %s", async (baseUrl) => {
    const origins: string[] = [];
    await client(baseUrl, async (input) => {
      origins.push(new URL(String(input)).origin);
      return Response.json({}, { status: 500 });
    })
      .listProjects()
      .catch(() => undefined);
    expect(origins).toEqual([baseUrl]);
  });
});

describe("MCP API client filters", () => {
  it("sends filters and preserves finding pagination", async () => {
    let requestedUrl = "";
    const client = new HttpVybentisApiClient({
      baseUrl: "https://api.example.test",
      accessToken: "access-token",
      organizationId: ids.organization,
      fetch: async (input) => {
        requestedUrl = String(input);
        return Response.json({
          data: [findingDetail],
          next_cursor: "opaque-next-cursor"
        });
      }
    });

    const page = await client.listFindings(ids.scan, {
      severity: "critical",
      state: "open",
      category: "security",
      cursor: "opaque-current-cursor",
      limit: 25
    });

    expect(page).toEqual({
      data: [findingDetail],
      next_cursor: "opaque-next-cursor"
    });
    const url = new URL(requestedUrl);
    expect(url.searchParams.get("severity")).toBe("critical");
    expect(url.searchParams.get("state")).toBe("open");
    expect(url.searchParams.get("category")).toBe("security");
    expect(url.searchParams.get("cursor")).toBe("opaque-current-cursor");
    expect(url.searchParams.get("limit")).toBe("25");
  });

  it("rejects legacy finding detail and bare verification scan responses", async () => {
    const client = new HttpVybentisApiClient({
      baseUrl: "https://api.example.test",
      accessToken: "access-token",
      organizationId: ids.organization,
      fetch: async (input) =>
        String(input).endsWith("/verify")
          ? Response.json(verificationScan, { status: 202 })
          : Response.json(finding)
    });

    await expect(client.getFinding(ids.finding)).rejects.toThrow();
    await expect(
      client.startVerification({
        findingId: ids.finding,
        locale: "en",
        targetAuthorizationConfirmed: true,
        idempotencyKey: "request-legacy-verify-0001"
      })
    ).rejects.toThrow();
  });
});

describe("agent limits and API key hygiene over stdio MCP", () => {
  type Upstream = {
    path: string;
    method: string;
    tool: string | null;
    idempotencyKey: string | null;
  };

  function connected(
    route: (path: string, request: Request) => Response | null
  ) {
    const upstream: Upstream[] = [];
    const upstreamFetch: typeof fetch = async (input, init) => {
      const request = new Request(input, init);
      const path = new URL(request.url).pathname;
      upstream.push({
        path,
        method: request.method,
        tool: request.headers.get("x-vybentis-mcp-tool"),
        idempotencyKey: request.headers.get("idempotency-key")
      });
      return (
        route(path, request) ??
        Response.json(
          { error: { code: "unexpected_test_path" } },
          { status: 404 }
        )
      );
    };
    const connect = async () => {
      const server = createVybentisMcpServer(
        new HttpVybentisApiClient({
          baseUrl: "https://api.example.test",
          accessToken: "mcp-access-token-123456789",
          organizationId: ids.organization,
          fetch: upstreamFetch
        })
      );
      const client = new Client({ name: "mcp-limit-test", version: "1.0.0" });
      const [clientTransport, serverTransport] =
        InMemoryTransport.createLinkedPair();
      await Promise.all([
        server.connect(serverTransport),
        client.connect(clientTransport)
      ]);
      return client;
    };
    return { upstream, connect };
  }

  function errorText(result: Awaited<ReturnType<Client["callTool"]>>) {
    const content = result.content as Array<{ type: string; text?: string }>;
    return JSON.parse(content[0]?.text ?? "{}") as {
      error: Record<string, unknown>;
    };
  }

  it("declares the calling tool and replays an idempotent scan start with the original result", async () => {
    const created = new Map<string, CompleteScan>();
    const { upstream, connect } = connected((path, request) => {
      if (path === `/v1/projects/${ids.project}/scans`) {
        const key = request.headers.get("idempotency-key") ?? "";
        const existing = created.get(key);
        const result = existing ?? scan;
        created.set(key, result);
        return Response.json(result, { status: 202 });
      }
      return null;
    });
    const client = await connect();
    try {
      const call = () =>
        client.callTool({
          name: "vybentis_scan_start",
          arguments: {
            project_id: ids.project,
            url: "https://example.com/",
            target_authorization_confirmed: true,
            idempotency_key: "agent-retry-scan-0001"
          }
        });
      const first = await call();
      const retry = await call();
      expect(first.isError).not.toBe(true);
      expect(retry.structuredContent).toEqual(first.structuredContent);
      expect(created.size).toBe(1);
    } finally {
      await client.close();
    }
    const scanCalls = upstream.filter(({ path }) => path.endsWith("/scans"));
    expect(scanCalls).toHaveLength(2);
    expect(
      scanCalls.every(
        ({ tool, idempotencyKey }) =>
          tool === "vybentis_scan_start" &&
          idempotencyKey === "agent-retry-scan-0001"
      )
    ).toBe(true);
  });

  it("maps a budget or rate limit denial to an actionable tool error", async () => {
    const { connect } = connected((path) => {
      if (path === `/v1/findings/${ids.finding}/fix-prompt`) {
        return Response.json(
          {
            error: {
              code: "agent_budget_exhausted",
              message: "This API key has used its monthly cost budget.",
              request_id: "req_budget",
              details: {
                budget: "cost_units",
                retry_after_seconds: 3600
              }
            }
          },
          { status: 429, headers: { "Retry-After": "3600" } }
        );
      }
      if (path === `/v1/findings/${ids.finding}`) {
        return Response.json(
          { error: { code: "agent_rate_limited", request_id: "req_rate" } },
          { status: 429, headers: { "Retry-After": "12" } }
        );
      }
      return null;
    });
    const client = await connect();
    try {
      const budget = await client.callTool({
        name: "vybentis_fix_prompt_get",
        arguments: { finding_id: ids.finding }
      });
      const rate = await client.callTool({
        name: "vybentis_finding_get",
        arguments: { finding_id: ids.finding }
      });
      expect(budget.isError).toBe(true);
      expect(errorText(budget).error).toEqual({
        code: "agent_budget_exhausted",
        message: "This API key has used its monthly cost budget.",
        retry_after_seconds: 3600,
        request_id: "req_budget",
        action: expect.stringContaining("Do not retry")
      });
      expect(rate.isError).toBe(true);
      expect(errorText(rate).error).toMatchObject({
        code: "agent_rate_limited",
        retry_after_seconds: 12,
        request_id: "req_rate",
        action: expect.stringContaining("same idempotency_key")
      });
    } finally {
      await client.close();
    }
  });

  it("tells the agent not to retry an insufficient scope", async () => {
    const { connect } = connected((path) => {
      if (path === `/v1/scans/${ids.scan}/reports/markdown`) {
        return Response.json(
          { error: { code: "insufficient_scope", request_id: "req_scope" } },
          { status: 403 }
        );
      }
      return null;
    });
    const client = await connect();
    try {
      const result = await client.callTool({
        name: "vybentis_report_get",
        arguments: { scan_id: ids.scan }
      });
      expect(result.isError).toBe(true);
      expect(errorText(result).error).toMatchObject({
        code: "insufficient_scope",
        request_id: "req_scope",
        action: expect.stringContaining("Do not retry")
      });
    } finally {
      await client.close();
    }
  });
});
