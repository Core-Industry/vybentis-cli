import { chmod, mkdtemp, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, dirname, join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  normalizeFinding,
  processToolRunner,
  repositoryToolEnvironment,
  runGitleaks,
  runOpengrep,
  runOsvScanner,
  runRepositoryTools
} from "../src/index.js";
import { withInstalledTools } from "./installed-tools.js";

let root = "";
afterEach(async () => {
  if (root) await rm(root, { recursive: true, force: true });
  root = "";
});

describe("repository tool adapters", () => {
  it("passes only PATH and fixed settings to external scanner tools", () => {
    const inherited = {
      PATH: "/usr/local/bin:/usr/bin",
      PROVIDER_SECRET: "must-not-reach-scanner"
    };
    expect(repositoryToolEnvironment(inherited, "/private/cache")).toEqual({
      PATH: inherited.PATH,
      XDG_CACHE_HOME: "/private/cache",
      NO_COLOR: "1"
    });
  });

  it("normalizes Gitleaks output without persisting the matched secret", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-gitleaks-test-`);
    let argumentsUsed: readonly string[] = [];
    const runner = withInstalledTools({
      async run(_command, args) {
        argumentsUsed = args;
        const reportPath = args[args.indexOf("--report-path") + 1]!;
        await writeFile(
          reportPath,
          JSON.stringify([
            {
              RuleID: "stripe-access-token",
              Description: "Stripe Access Token",
              File: `${root}/src/payment.ts`,
              StartLine: 12,
              Secret: "sk_live_must_never_escape_1234567890", // gitleaks:allow synthetic scanner output
              Fingerprint: "fixture-fingerprint"
            }
          ])
        );
        return { exitCode: 0, stdout: "", stderr: "" };
      }
    });

    const result = await runGitleaks(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner
    );

    expect(argumentsUsed).toContain("--redact=100");
    expect(result.coverage).toBe("completed");
    expect(result.findings[0]).toMatchObject({
      ruleId: "SEC_SECRET_001",
      engine: { name: "gitleaks", version: "8.30.0" },
      evidence: [{ assetIdentity: "src/payment.ts" }]
    });
    expect(JSON.stringify(result)).not.toContain("sk_live_must_never_escape");
  });

  it("marks malformed Gitleaks reports incomplete instead of clean", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-gitleaks-invalid-test-`);
    const runner = withInstalledTools({
      async run(_command, args) {
        const reportPath = args[args.indexOf("--report-path") + 1]!;
        await writeFile(reportPath, "{");
        return { exitCode: 0, stdout: "", stderr: "" };
      }
    });

    await expect(
      runGitleaks(root, "2026-08-23T20:00:00.000Z", "en", runner)
    ).resolves.toMatchObject({ coverage: "incomplete", findings: [] });
  });

  it("rejects oversized Gitleaks report files", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-gitleaks-large-test-`);
    const runner = withInstalledTools({
      async run(_command, args) {
        const reportPath = args[args.indexOf("--report-path") + 1]!;
        await writeFile(reportPath, Buffer.alloc(10_000_001, 0x20));
        return { exitCode: 0, stdout: "", stderr: "" };
      }
    });

    await expect(
      runGitleaks(root, "2026-08-23T20:00:00.000Z", "en", runner)
    ).resolves.toMatchObject({ coverage: "incomplete", findings: [] });
  });

  it("normalizes locked dependency vulnerabilities from OSV", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-osv-test-`);
    const runner = withInstalledTools({
      async run(command, args) {
        expect(command).toBe("osv-scanner");
        expect(args).toEqual([
          "scan",
          "source",
          "--format",
          "json",
          "--all-packages",
          "--recursive",
          root
        ]);
        return {
          exitCode: 1,
          stderr: "",
          stdout: JSON.stringify({
            results: [
              {
                source: { path: `${root}/pnpm-lock.yaml` },
                packages: [
                  {
                    package: {
                      name: "example-package",
                      version: "1.0.0",
                      ecosystem: "npm"
                    },
                    vulnerabilities: [
                      {
                        id: "GHSA-xxxx-yyyy-zzzz",
                        summary: "Fixture advisory",
                        severity: [
                          {
                            score:
                              "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                          }
                        ]
                      },
                      {
                        id: "GHSA-medium-fixture",
                        summary: "Medium fixture advisory",
                        severity: [{ score: "5.3" }]
                      }
                    ]
                  }
                ]
              }
            ]
          })
        };
      }
    });

    const result = await runOsvScanner(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner
    );
    expect(result.findings[0]).toMatchObject({
      ruleId: "DEP_VULN_001",
      title: expect.stringContaining("GHSA-xxxx-yyyy-zzzz"),
      severity: "critical"
    });
    expect(result.findings[1]).toMatchObject({
      title: expect.stringContaining("GHSA-medium-fixture"),
      severity: "medium"
    });
    expect(result.coverage).toBe("completed");
  });

  it.each([
    [0, "{}"],
    [0, JSON.stringify({ results: [{ source: { path: "pnpm-lock.yaml" } }] })],
    [0, JSON.stringify({ results: [] })],
    [
      0,
      JSON.stringify({
        results: [{ source: { path: "pnpm-lock.yaml" }, packages: [] }]
      })
    ],
    [
      0,
      JSON.stringify({
        results: [{ source: { path: "pnpm-lock.yaml" }, packages: [{}] }]
      })
    ],
    [
      0,
      JSON.stringify({
        results: [
          {
            source: { path: "pnpm-lock.yaml" },
            packages: [{ package: { name: "unversioned" } }]
          }
        ]
      })
    ],
    [1, "{}"]
  ])(
    "keeps malformed OSV output incomplete at exit code %i",
    async (exitCode, stdout) => {
      root = await mkdtemp(`${tmpdir()}/vybentis-osv-malformed-test-`);
      const result = await runOsvScanner(
        root,
        "2026-08-23T20:00:00.000Z",
        "en",
        withInstalledTools({
          async run() {
            return { exitCode, stdout, stderr: "private tool output" };
          }
        })
      );

      expect(result).toMatchObject({ coverage: "incomplete", findings: [] });
      expect(JSON.stringify(result)).not.toContain("private tool output");
    }
  );

  it("accepts a structurally valid OSV scan with no vulnerabilities", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-osv-clean-test-`);
    const result = await runOsvScanner(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      withInstalledTools({
        async run() {
          return {
            exitCode: 0,
            stderr: "",
            stdout: JSON.stringify({
              results: [
                {
                  source: { path: `${root}/pnpm-lock.yaml` },
                  packages: [
                    {
                      package: {
                        name: "fixture",
                        version: "1.0.0",
                        ecosystem: "npm"
                      },
                      vulnerabilities: []
                    }
                  ]
                }
              ]
            })
          };
        }
      })
    );

    expect(result).toMatchObject({ coverage: "completed", findings: [] });
  });

  it.each([
    [128, "no supported dependency packages"],
    [127, "general tool error (exit code 127)"]
  ])(
    "keeps OSV exit code %i incomplete without exposing scanner output",
    async (exitCode, expectedReason) => {
      root = await mkdtemp(`${tmpdir()}/vybentis-osv-failure-test-`);
      const result = await runOsvScanner(
        root,
        "2026-08-23T20:00:00.000Z",
        "en",
        withInstalledTools({
          async run() {
            return {
              exitCode,
              stdout: "customer source must not be copied",
              stderr: "private registry token must not be copied"
            };
          }
        })
      );
      expect(result).toMatchObject({
        coverage: "incomplete",
        coverageReason: expect.stringContaining(expectedReason),
        findings: []
      });
      expect(JSON.stringify(result)).not.toContain("customer source");
      expect(JSON.stringify(result)).not.toContain("private registry token");
    }
  );

  it("distinguishes an OSV timeout without exposing its exception", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-osv-timeout-test-`);
    const result = await runOsvScanner(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      withInstalledTools({
        async run() {
          throw new Error("repository_tool_timeout");
        }
      })
    );
    expect(result).toMatchObject({
      coverage: "incomplete",
      coverageReason: expect.stringContaining("time limit"),
      findings: []
    });
  });

  it("normalizes only bounded Opengrep result metadata", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-opengrep-test-`);
    const runner = withInstalledTools({
      async run(command) {
        expect(command).toBe("opengrep");
        return {
          exitCode: 0,
          stderr: "",
          stdout: JSON.stringify({
            results: [
              {
                check_id: "vybentis.javascript.command-injection",
                path: `${root}/src/unsafe.ts`,
                start: { line: 8 },
                extra: {
                  message:
                    "Use an argument array and an allowlisted executable.",
                  severity: "ERROR",
                  lines: "customer source must not be copied"
                }
              }
            ]
          })
        };
      }
    });

    const result = await runOpengrep(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner,
      "/opt/vybentis/opengrep-rules.yml"
    );
    expect(result.findings[0]).toMatchObject({
      ruleId: "SEC_STATIC_001",
      severity: "high",
      evidence: [{ assetIdentity: "src/unsafe.ts" }]
    });
    expect(JSON.stringify(result)).not.toContain("customer source must not");
  });

  it("reports incomplete coverage when an isolated tool cannot run", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-tool-failure-test-`);
    const runner = withInstalledTools({
      async run() {
        throw new Error("tool_missing");
      }
    });
    await expect(
      runOpengrep(root, "2026-08-23T20:00:00.000Z", "en", runner)
    ).resolves.toMatchObject({ coverage: "incomplete", findings: [] });
  });

  it("keeps tool finding fingerprints stable when source lines move", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-tool-fingerprint-test-`);
    let line = 12;
    const runner = withInstalledTools({
      async run(command, args) {
        if (command === "gitleaks") {
          const reportPath = args[args.indexOf("--report-path") + 1]!;
          await writeFile(
            reportPath,
            JSON.stringify([
              {
                RuleID: "stripe-access-token",
                Description: "Stripe Access Token",
                File: `${root}/src/payment.ts`,
                StartLine: line,
                Fingerprint: `src/payment.ts:stripe-access-token:${line}`
              }
            ])
          );
          return { exitCode: 0, stdout: "", stderr: "" };
        }
        return {
          exitCode: 0,
          stderr: "",
          stdout: JSON.stringify({
            results: [
              {
                check_id: "vybentis.javascript.command-injection",
                path: `${root}/src/unsafe.ts`,
                start: { line },
                extra: {
                  message: "Use an allowlisted executable.",
                  severity: "ERROR",
                  lines: "exec(userInput)"
                }
              }
            ]
          })
        };
      }
    });
    const context = (findingId: string) => ({
      findingId,
      scanId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa10",
      projectId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa20",
      observedAt: "2026-08-23T20:00:00.000Z"
    });

    const gitleaksBefore = await runGitleaks(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner
    );
    const opengrepBefore = await runOpengrep(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner
    );
    line = 87;
    const gitleaksAfter = await runGitleaks(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner
    );
    const opengrepAfter = await runOpengrep(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner
    );

    const normalized = [
      gitleaksBefore.findings[0],
      gitleaksAfter.findings[0],
      opengrepBefore.findings[0],
      opengrepAfter.findings[0]
    ].map((finding, index) =>
      normalizeFinding(
        finding!,
        context(`018f47a0-7b8b-7ae1-9f30-aaaaaaaaaaa${index + 1}`)
      )
    );
    expect(normalized[0]?.fingerprint).toBe(normalized[1]?.fingerprint);
    expect(normalized[2]?.fingerprint).toBe(normalized[3]?.fingerprint);
    expect(normalized[0]?.evidence[0]?.location).toBe("src/payment.ts:12");
    expect(normalized[1]?.evidence[0]?.location).toBe("src/payment.ts:87");
    expect(normalized[2]?.evidence[0]?.location).toBe("src/unsafe.ts:12");
    expect(normalized[3]?.evidence[0]?.location).toBe("src/unsafe.ts:87");
  });

  it("does not start repository tools after the shared time budget is exhausted", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-tool-budget-test-`);
    const runner = withInstalledTools({
      async run() {
        throw new Error("tool_must_not_start");
      }
    });

    const results = await runRepositoryTools(
      root,
      "2026-08-23T20:00:00.000Z",
      "en",
      runner,
      500
    );

    expect(results).toHaveLength(3);
    expect(results.every((result) => result.coverage === "incomplete")).toBe(
      true
    );
  });

  it.each([
    ["gitleaks", runGitleaks, "8.30.0"],
    ["osv-scanner", runOsvScanner, "2.5.1"],
    ["opengrep", runOpengrep, "1.27.1"]
  ] as const)(
    "runs %s only when the expected version is installed",
    async (command, run, expected) => {
      root = await mkdtemp(`${tmpdir()}/vybentis-tool-version-test-`);
      const scan = async (
        probe: () => Promise<{ exitCode: number; stdout: string }>
      ) => {
        const calls: string[][] = [];
        const result = await run(root, "2026-08-23T20:00:00.000Z", "en", {
          async run(called, args, options) {
            calls.push([called, ...args]);
            if (calls.length === 1) {
              expect(options.timeoutMs).toBeLessThanOrEqual(10_000);
              return { stderr: "", ...(await probe()) };
            }
            throw new Error("scan_started");
          }
        });
        expect(result).toMatchObject({ coverage: "incomplete", findings: [] });
        expect(calls[0]?.[0]).toBe(command);
        return { result, scanned: calls.length > 1 };
      };
      const version = (stdout: string) => async () => ({ exitCode: 0, stdout });

      const matched = await scan(version(`v${expected}\n`));
      expect(matched.scanned).toBe(true);
      expect(matched.result.engine).toEqual({
        name: command,
        version: expected
      });

      const mismatched = await scan(
        version(`${command} 7.0.0\nVersion ${expected} is available\n`)
      );
      expect(mismatched.scanned).toBe(false);
      expect(mismatched.result.engine.version).toBe("7.0.0");
      expect(mismatched.result.coverageReason).toContain(
        `7.0.0 is installed, but version ${expected} is required`
      );

      const prerelease = await scan(version(`${expected}-rc1`));
      expect(prerelease.scanned).toBe(false);
      expect(prerelease.result.engine.version).toBe(expected);
      expect(prerelease.result.coverageReason).toContain(`${expected}-rc1`);

      const missing = await scan(async () => {
        throw Object.assign(new Error("not found"), { code: "ENOENT" });
      });
      expect(missing.result.engine.version).toBe("0.0.0");
      expect(missing.result.coverageReason).toContain("is not installed");

      const timedOut = await scan(async () => {
        throw new Error("repository_tool_timeout");
      });
      expect(timedOut.result.engine.version).toBe("0.0.0");
      expect(timedOut.result.coverageReason).toContain("in time");

      for (const probe of [
        version("unknown"),
        async () => ({ exitCode: 2, stdout: expected })
      ]) {
        const failed = await scan(probe);
        expect(failed.scanned).toBe(false);
        expect(failed.result.engine.version).toBe("0.0.0");
      }
    }
  );

  it("gives every tool run a private cache directory and removes it", async () => {
    root = await mkdtemp(`${tmpdir()}/vybentis-tool-cache-test-`);
    const run = async () => {
      const { stdout } = await processToolRunner.run(
        process.execPath,
        [
          "-e",
          `const { XDG_CACHE_HOME: path } = process.env;
           const { mode } = require("node:fs").statSync(path);
           require("node:fs").writeFileSync(path + "/entry", "cached");
           console.log(JSON.stringify({ path, mode: mode & 0o777 }));`
        ],
        { cwd: root, timeoutMs: 10_000, maxOutputBytes: 10_000 }
      );
      return JSON.parse(stdout) as { path: string; mode: number };
    };
    const [first, second] = [await run(), await run()];
    expect(first.path).not.toBe(second.path);
    for (const { path, mode } of [first, second]) {
      expect(dirname(path)).toBe(tmpdir());
      if (process.platform !== "win32") expect(mode).toBe(0o700);
      await expect(stat(path)).rejects.toMatchObject({ code: "ENOENT" });
    }
  });

  it.skipIf(process.platform === "win32")(
    "stops a real tool that hangs during the version probe",
    async () => {
      root = await mkdtemp(`${tmpdir()}/vybentis-tool-hang-test-`);
      const tools = await mkdtemp(`${tmpdir()}/vybentis-tool-hang-bin-`);
      const executable = join(tools, "gitleaks");
      await writeFile(executable, "#!/bin/sh\nsleep 5\necho 8.30.0\n");
      await chmod(executable, 0o755);
      const path = process.env.PATH;
      process.env.PATH = `${tools}${delimiter}${path}`;
      const startedAt = performance.now();
      try {
        const result = await runGitleaks(
          root,
          "2026-08-23T20:00:00.000Z",
          "en",
          processToolRunner,
          300
        );
        expect(result.coverageReason).toContain("in time");
      } finally {
        process.env.PATH = path;
        await rm(tools, { recursive: true, force: true });
      }
      expect(performance.now() - startedAt).toBeLessThan(3_000);
      expect(await readdir(root)).toEqual([]);
    }
  );
});
