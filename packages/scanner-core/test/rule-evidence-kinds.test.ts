import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";

import type { EngineResult } from "@vybentis/contracts";
import { allRuleMetadata, findRuleMetadata } from "@vybentis/rules";
import { afterEach, describe, expect, it } from "vitest";

import {
  runGitleaks,
  runOpengrep,
  runOsvScanner,
  scanFirstPartyRepository
} from "../src/index.js";
import { withInstalledTools } from "./installed-tools.js";

const observedAt = "2026-08-23T20:00:00.000Z";
let temporaryRoot = "";

afterEach(async () => {
  if (temporaryRoot) {
    await rm(temporaryRoot, { recursive: true, force: true });
    temporaryRoot = "";
  }
});

function collectEvidenceKinds(
  results: readonly EngineResult[]
): ReadonlyMap<string, ReadonlySet<string>> {
  const emitted = new Map<string, Set<string>>();
  for (const result of results) {
    for (const finding of result.findings) {
      const metadata = findRuleMetadata(finding.ruleId);
      expect(metadata, `Missing metadata for ${finding.ruleId}`).not.toBeNull();
      expect(finding.ruleVersion).toBe(metadata?.version);
      const kinds = emitted.get(finding.ruleId) ?? new Set<string>();
      for (const evidence of finding.evidence) {
        expect(
          metadata?.evidenceKinds,
          `${finding.ruleId} emitted undeclared evidence kind ${evidence.kind}`
        ).toContain(evidence.kind);
        kinds.add(evidence.kind);
      }
      emitted.set(finding.ruleId, kinds);
    }
  }
  return emitted;
}

function expectExactKinds(
  emitted: ReadonlyMap<string, ReadonlySet<string>>,
  ruleId: string
): void {
  const metadata = findRuleMetadata(ruleId);
  expect(metadata).not.toBeNull();
  expect([...(emitted.get(ruleId) ?? [])].sort()).toEqual(
    [...(metadata?.evidenceKinds ?? [])].sort()
  );
}

describe("rule registry evidence kinds", () => {
  it("matches the evidence kinds emitted by every repository scanner", async () => {
    temporaryRoot = await mkdtemp(`${tmpdir()}/vybentis-evidence-kinds-`);
    const toolRunner = withInstalledTools({
      async run(command, args) {
        if (command === "gitleaks") {
          const reportPath = args[args.indexOf("--report-path") + 1];
          if (!reportPath) throw new Error("Missing Gitleaks report path");
          await writeFile(
            reportPath,
            JSON.stringify([
              {
                RuleID: "generic-api-key",
                Description: "Synthetic API key",
                File: `${temporaryRoot}/src/config.ts`,
                StartLine: 3,
                Fingerprint: "generic-api-key:src/config.ts"
              }
            ])
          );
          return { exitCode: 0, stdout: "", stderr: "" };
        }
        if (command === "osv-scanner") {
          return {
            exitCode: 1,
            stderr: "",
            stdout: JSON.stringify({
              results: [
                {
                  source: { path: `${temporaryRoot}/pnpm-lock.yaml` },
                  packages: [
                    {
                      package: {
                        name: "synthetic-package",
                        version: "1.0.0",
                        ecosystem: "npm"
                      },
                      vulnerabilities: [{ id: "GHSA-synthetic-fixture" }]
                    }
                  ]
                }
              ]
            })
          };
        }
        if (command === "opengrep") {
          return {
            exitCode: 0,
            stderr: "",
            stdout: JSON.stringify({
              results: [
                {
                  check_id: "vybentis.synthetic.command-injection",
                  path: `${temporaryRoot}/src/unsafe.ts`,
                  start: { line: 2 },
                  extra: {
                    message: "Use an allowlisted executable.",
                    severity: "ERROR",
                    lines: "exec(input)"
                  }
                }
              ]
            })
          };
        }
        throw new Error(`Unexpected repository tool: ${command}`);
      }
    });

    const repositoryInput = {
      files: [
        {
          path: ".env.production",
          content: "NEXT_PUBLIC_MISTRAL_API_KEY=synthetic_server_key_123456789"
        }
      ],
      observedAt
    } as const;

    const results = await Promise.all([
      scanFirstPartyRepository(repositoryInput),
      runGitleaks(temporaryRoot, observedAt, "en", toolRunner),
      runOsvScanner(temporaryRoot, observedAt, "en", toolRunner),
      runOpengrep(temporaryRoot, observedAt, "en", toolRunner)
    ]);

    const emitted = collectEvidenceKinds(results);
    expect(emitted.size).toBeGreaterThan(0);
    expectExactKinds(emitted, "SEC_SECRET_001");
    expect([...(emitted.get("DEP_VULN_001") ?? [])].sort()).toEqual([
      "dependency_coordinate",
      "repository_tool_result",
      "vulnerability_evidence_quality",
      "vulnerability_identifier"
    ]);
    expectExactKinds(emitted, "SEC_STATIC_001");
    expect([...(emitted.get("SEC_SECRET_019") ?? [])]).toEqual([
      "repository_source"
    ]);

    for (const metadata of allRuleMetadata) {
      expect(new Set(metadata.evidenceKinds).size).toBe(
        metadata.evidenceKinds.length
      );
    }
  });
});
