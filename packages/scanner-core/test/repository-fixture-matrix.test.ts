import { readdir, readFile } from "node:fs/promises";
import { relative, resolve, sep } from "node:path";

import { describe, expect, it } from "vitest";
import { z } from "zod";

import {
  runOsvScanner,
  scanFirstPartyRepository,
  type ScanFile
} from "../src/index.js";
import { withInstalledTools } from "./installed-tools.js";

const matrixRoot = resolve(
  import.meta.dirname,
  "../../../fixtures/repository-matrix"
);
const observedAt = "2026-08-23T20:00:00.000Z";
const providerCredentialPattern =
  /(?:\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b)/;

const expectedFindingSchema = z
  .object({
    ruleId: z.string().min(1),
    asset: z.string().min(1)
  })
  .strict();

const manifestSchema = z
  .object({
    schemaVersion: z.literal(1),
    id: z.string().regex(/^[a-z0-9-]+$/),
    stack: z.enum([
      "lovable-supabase",
      "nextjs-supabase",
      "nextjs-firebase",
      "replit-express",
      "static-marketing"
    ]),
    variant: z.enum(["vulnerable", "secure"]),
    description: z.string().min(1),
    repositoryRoot: z.string().min(1),
    osvResult: z.string().min(1),
    expectations: z
      .object({
        repository: z
          .object({
            present: z.array(expectedFindingSchema),
            absentRuleIds: z.array(z.string().min(1))
          })
          .strict(),
        dependencies: z
          .object({
            present: z.array(expectedFindingSchema),
            absentRuleIds: z.array(z.string().min(1))
          })
          .strict()
      })
      .strict()
  })
  .strict();

const osvFixtureSchema = z
  .object({
    results: z.array(
      z
        .object({
          source: z.object({ path: z.string().min(1) }).passthrough(),
          packages: z.array(
            z
              .object({
                package: z
                  .object({
                    name: z.string().min(1),
                    version: z.string().min(1),
                    ecosystem: z.string().min(1)
                  })
                  .passthrough(),
                vulnerabilities: z.array(z.unknown())
              })
              .passthrough()
          )
        })
        .passthrough()
    )
  })
  .passthrough();

const packageLockSchema = z
  .object({
    packages: z.record(
      z.string(),
      z.object({ version: z.string().optional() }).passthrough()
    )
  })
  .passthrough();

async function findNamedFiles(
  directory: string,
  name: string
): Promise<string[]> {
  const entries = await readdir(directory, { withFileTypes: true });
  const files = await Promise.all(
    entries
      .sort((left, right) => left.name.localeCompare(right.name))
      .map(async (entry) => {
        const absolute = resolve(directory, entry.name);
        if (entry.isDirectory()) return findNamedFiles(absolute, name);
        return entry.name === name ? [absolute] : [];
      })
  );
  return files.flat();
}

async function readRepositoryAt(root: string): Promise<ScanFile[]> {
  const visit = async (directory: string): Promise<ScanFile[]> => {
    const entries = await readdir(directory, { withFileTypes: true });
    const files = await Promise.all(
      entries
        .sort((left, right) => left.name.localeCompare(right.name))
        .map(async (entry): Promise<ScanFile[]> => {
          const absolute = resolve(directory, entry.name);
          if (entry.isDirectory()) return visit(absolute);
          return [
            {
              path: relative(root, absolute).replaceAll(sep, "/"),
              content: await readFile(absolute, "utf8")
            }
          ];
        })
    );
    return files.flat();
  };
  return visit(root);
}

function resolveInside(root: string, child: string): string {
  const absolute = resolve(root, child);
  if (absolute !== root && !absolute.startsWith(`${root}${sep}`)) {
    throw new Error(`Fixture path escapes its variant root: ${child}`);
  }
  return absolute;
}

function sortedFindings(
  findings: readonly Readonly<{ ruleId: string; asset: string }>[]
): ReadonlyArray<Readonly<{ ruleId: string; asset: string }>> {
  return findings
    .map((finding) => ({ ...finding }))
    .sort((left, right) =>
      `${left.ruleId}:${left.asset}`.localeCompare(
        `${right.ruleId}:${right.asset}`
      )
    );
}

function resultFindings(
  findings: readonly Readonly<{
    ruleId: string;
    evidence: readonly Readonly<{ assetIdentity: string }>[];
  }>[]
): ReadonlyArray<Readonly<{ ruleId: string; asset: string }>> {
  return sortedFindings(
    findings.map((finding) => {
      const asset = finding.evidence[0]?.assetIdentity;
      if (!asset) throw new Error(`Finding ${finding.ruleId} has no asset`);
      return { ruleId: finding.ruleId, asset };
    })
  );
}

function proveAbsent(
  actualRuleIds: readonly string[],
  absentRuleIds: readonly string[],
  fixtureId: string,
  scanner: string
): void {
  for (const ruleId of absentRuleIds) {
    expect(
      actualRuleIds,
      `${fixtureId} unexpectedly produced ${ruleId} in ${scanner}`
    ).not.toContain(ruleId);
  }
}

describe("repository production fixture matrix", () => {
  it("matches every manifest against repository and dependency scanner results", async () => {
    const manifestFiles = await findNamedFiles(matrixRoot, "manifest.json");
    expect(manifestFiles).toHaveLength(10);

    const manifests = await Promise.all(
      manifestFiles.map(async (manifestFile) => ({
        file: manifestFile,
        manifest: manifestSchema.parse(
          JSON.parse(await readFile(manifestFile, "utf8"))
        )
      }))
    );
    expect(new Set(manifests.map(({ manifest }) => manifest.id)).size).toBe(10);

    for (const stack of manifestSchema.shape.stack.options) {
      expect(
        new Set(
          manifests
            .filter(({ manifest }) => manifest.stack === stack)
            .map(({ manifest }) => manifest.variant)
        ),
        `${stack} must have vulnerable and secure variants`
      ).toEqual(new Set(["vulnerable", "secure"]));
    }

    for (const { file, manifest } of manifests) {
      const variantRoot = resolve(file, "..");
      const repositoryRoot = resolveInside(
        variantRoot,
        manifest.repositoryRoot
      );
      const repositoryFiles = await readRepositoryAt(repositoryRoot);
      expect(
        repositoryFiles.map(({ content }) => content).join("\n"),
        `${manifest.id} must contain only clearly synthetic secret values`
      ).not.toMatch(providerCredentialPattern);
      const repositoryResult = await scanFirstPartyRepository({
        files: repositoryFiles,
        observedAt
      });
      expect(repositoryResult.coverage, manifest.id).toBe("completed");
      expect(resultFindings(repositoryResult.findings), manifest.id).toEqual(
        sortedFindings(manifest.expectations.repository.present)
      );
      proveAbsent(
        repositoryResult.findings.map(({ ruleId }) => ruleId),
        manifest.expectations.repository.absentRuleIds,
        manifest.id,
        "repository scanner"
      );

      const osvPayload = await readFile(
        resolveInside(variantRoot, manifest.osvResult),
        "utf8"
      );
      const parsedOsvPayload = osvFixtureSchema.parse(JSON.parse(osvPayload));
      const packageLock = packageLockSchema.parse(
        JSON.parse(
          await readFile(resolve(repositoryRoot, "package-lock.json"), "utf8")
        )
      );
      for (const result of parsedOsvPayload.results) {
        await expect(
          readFile(resolveInside(repositoryRoot, result.source.path), "utf8")
        ).resolves.toBeTypeOf("string");
        for (const dependency of result.packages) {
          expect(
            packageLock.packages[`node_modules/${dependency.package.name}`]
              ?.version,
            `${manifest.id} OSV evidence must match its static lockfile`
          ).toBe(dependency.package.version);
        }
      }
      const runner = withInstalledTools({
        async run(command, args, options) {
          expect(command).toBe("osv-scanner");
          expect(args).toEqual([
            "scan",
            "source",
            "--format",
            "json",
            "--all-packages",
            "--recursive",
            repositoryRoot
          ]);
          expect(options.cwd).toBe(repositoryRoot);
          return {
            exitCode: parsedOsvPayload.results.length > 0 ? 1 : 0,
            stdout: osvPayload,
            stderr: ""
          };
        }
      });
      const dependencyResult = await runOsvScanner(
        repositoryRoot,
        observedAt,
        "en",
        runner
      );
      expect(dependencyResult.coverage, manifest.id).toBe("completed");
      expect(resultFindings(dependencyResult.findings), manifest.id).toEqual(
        sortedFindings(manifest.expectations.dependencies.present)
      );
      proveAbsent(
        dependencyResult.findings.map(({ ruleId }) => ruleId),
        manifest.expectations.dependencies.absentRuleIds,
        manifest.id,
        "dependency scanner"
      );
    }
  });
});
