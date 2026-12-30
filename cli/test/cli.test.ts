import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, resolve } from "node:path";

import { RULE_PACK_VERSION } from "@vybentis/contracts";
import type { RepositoryToolRunner } from "@vybentis/scanner-core";
import { afterEach, describe, expect, it } from "vitest";

import { withInstalledTools } from "../../packages/scanner-core/test/installed-tools.js";
import { loadCliConfig, runCli, type CliIo } from "../src/index.js";

function completedTools(): RepositoryToolRunner {
  return withInstalledTools({
    async run(command, args) {
      if (command === "gitleaks") {
        const report = args[args.indexOf("--report-path") + 1]!;
        await writeFile(report, "[]");
      }
      if (command === "opengrep") {
        const config = args[args.indexOf("--config") + 1];
        expect(config).toBeDefined();
        expect(await readFile(config!, "utf8")).toContain(
          "vybentis.javascript.dynamic-eval"
        );
      }
      if (command === "osv-scanner") {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            results: [
              {
                source: { path: "package-lock.json" },
                packages: [
                  {
                    package: {
                      name: "fixture-dependency",
                      version: "1.0.0",
                      ecosystem: "npm"
                    },
                    vulnerabilities: []
                  }
                ]
              }
            ]
          }),
          stderr: ""
        };
      }
      return {
        exitCode: 0,
        stdout: JSON.stringify({ results: [] }),
        stderr: ""
      };
    }
  });
}

function toolsWithFindings(): RepositoryToolRunner {
  return withInstalledTools({
    async run(command, args) {
      if (command === "gitleaks") {
        const report = args[args.indexOf("--report-path") + 1]!;
        await writeFile(
          report,
          JSON.stringify([
            {
              RuleID: "fixture-secret",
              File: "src/external-secret.ts",
              StartLine: 1,
              Fingerprint: "fixture-secret-fingerprint"
            }
          ])
        );
        return { exitCode: 0, stdout: "", stderr: "" };
      }
      if (command === "osv-scanner") {
        return {
          exitCode: 1,
          stdout: JSON.stringify({
            results: [
              {
                source: { path: "package-lock.json" },
                packages: [
                  {
                    package: {
                      name: "fixture-dependency",
                      version: "1.0.0",
                      ecosystem: "npm"
                    },
                    vulnerabilities: [
                      {
                        id: "GHSA-xxxx-yyyy-filter",
                        summary: "Synthetic CLI filter fixture",
                        severity: [{ score: "8.1" }]
                      }
                    ]
                  }
                ]
              }
            ]
          }),
          stderr: ""
        };
      }
      return {
        exitCode: 0,
        stdout: JSON.stringify({
          results: [
            {
              check_id: "vybentis.fixture.static",
              path: "src/static.ts",
              start: { line: 1 },
              extra: { message: "Synthetic static finding", severity: "ERROR" }
            }
          ]
        }),
        stderr: ""
      };
    }
  });
}

function identityFactory() {
  let value = 1;
  return () => `018f47a0-7b8b-7ae1-9f30-${String(value++).padStart(12, "0")}`;
}

function capture() {
  let stdout = "";
  let stderr = "";
  const stdoutWrites: string[] = [];
  const io: CliIo = {
    stdout: (value) => {
      stdout += value;
      stdoutWrites.push(value);
    },
    stderr: (value) => {
      stderr += value;
    }
  };
  return {
    io,
    stdout: () => stdout,
    stderr: () => stderr,
    stdoutWrites: () => [...stdoutWrites]
  };
}

let temporary = "";
afterEach(async () => {
  if (temporary) await rm(temporary, { recursive: true, force: true });
  temporary = "";
});

describe("Vybentis CLI", () => {
  it("scans a private vulnerable fixture locally and blocks configured CI policy", async () => {
    const output = capture();
    const code = await runCli(
      [
        "scan",
        resolve(
          import.meta.dirname,
          "../../fixtures/vulnerable/repository-security"
        ),
        "--local",
        "--allow-partial",
        "--format",
        "json"
      ],
      output.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );

    const report = JSON.parse(output.stdout()) as {
      scan: {
        findings: Array<{ rule_id: string }>;
        launch_gate_decision: {
          gate: string;
          blocker_rule_ids: string[];
          review_rule_ids: string[];
          coverage_complete: boolean;
        };
      };
    };
    expect(code).toBe(1);
    expect(report.scan.findings.map((finding) => finding.rule_id)).toContain(
      "SEC_FIREBASE_001"
    );
    expect(report.scan.launch_gate_decision).toEqual({
      gate: "blocked",
      blocker_rule_ids: expect.arrayContaining(["SEC_FIREBASE_001"]),
      review_rule_ids: expect.any(Array),
      coverage_complete: false
    });
    expect(output.stdout()).not.toContain("sk_test_fixturevalue1234567890"); // gitleaks:allow synthetic redaction assertion
  });

  it("persists a fail closed central Complete assessment for the secure counterpart", async () => {
    const output = capture();
    const code = await runCli(
      [
        "scan",
        resolve(
          import.meta.dirname,
          "../../fixtures/secure/repository-security"
        ),
        "--local",
        "--allow-partial",
        "--format",
        "json"
      ],
      output.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );
    const report = JSON.parse(output.stdout()) as {
      locale: string;
      scan: {
        findings: unknown[];
        state: string;
        launch_gate: string;
        launch_gate_decision: {
          gate: string;
          blocker_rule_ids: string[];
          review_rule_ids: string[];
          coverage_complete: boolean;
        };
        scoring_policy_version: string;
        coverage: Array<{
          category: string;
          state: string;
          reason?: string;
        }>;
        scores: {
          policy_version: string;
          status: string;
          overall: number | null;
          eligible_weight: number;
          applicable_weight: number;
          categories: Array<{
            category: string;
            coverage: string;
            score: number | null;
          }>;
        };
      };
    };
    expect(code).toBe(0);
    expect(report.locale).toBe("en");
    expect(report.scan.findings).toEqual([]);
    expect(report.scan.state).toBe("partial");
    expect(report.scan.launch_gate).toBe("review");
    expect(report.scan.launch_gate_decision).toEqual({
      gate: "review",
      blocker_rule_ids: [],
      review_rule_ids: [],
      coverage_complete: false
    });
    expect(report.scan.scoring_policy_version).toBe("2.0.0");
    expect(report.scan.scores).toMatchObject({
      policy_version: "2.0.0",
      status: "partial",
      overall: null,
      eligible_weight: 42.5,
      applicable_weight: 100
    });
    expect(report.scan.scores.categories).toHaveLength(8);
    expect(report.scan.scores.categories).toContainEqual(
      expect.objectContaining({
        category: "security",
        coverage: "completed",
        score: 100
      })
    );
    expect(report.scan.scores.categories).toContainEqual(
      expect.objectContaining({
        category: "seo",
        coverage: "not_tested",
        score: null
      })
    );
    expect(report.scan.scores.categories).toContainEqual(
      expect.objectContaining({
        category: "privacy",
        coverage: "not_tested",
        score: null
      })
    );
    expect(report.scan.scores.categories).toContainEqual(
      expect.objectContaining({
        category: "code_quality",
        coverage: "not_tested",
        score: null
      })
    );
    expect(report.scan.coverage).toContainEqual({
      category: "privacy",
      state: "not_tested",
      reason: `Rule Pack ${RULE_PACK_VERSION} contains no deterministic privacy rules. Privacy was not tested.`
    });
    expect(report.scan.coverage).toContainEqual({
      category: "code_quality",
      state: "not_tested",
      reason: `Rule Pack ${RULE_PACK_VERSION} contains no deterministic code quality rules. Code quality was not tested.`
    });
  });

  it("renders the same partial assessment in localized human output", async () => {
    const target = resolve(
      import.meta.dirname,
      "../../fixtures/secure/repository-security"
    );
    const english = capture();
    const englishCode = await runCli(
      ["scan", target, "--local", "--format", "human"],
      english.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );

    expect(englishCode).toBe(6);
    expect(english.stdout()).toContain("Launch gate: Needs work [review]");
    expect(english.stdout()).toContain("Coverage complete: No");
    expect(english.stdout()).toContain("Blocker rule IDs: None");
    expect(english.stdout()).toContain("Review rule IDs: None");
    expect(english.stdout()).toContain("Score status: partial");
    expect(english.stdout()).toContain("Overall readiness: Not scored");
    expect(english.stdout()).toContain("Scoring policy: 2.0.0");
    expect(english.stdout()).toContain(
      "SEO [seo]: Not scored | not tested | weight: 15"
    );

    const german = capture();
    const germanCode = await runCli(
      [
        "scan",
        target,
        "--local",
        "--allow-partial",
        "--format",
        "human",
        "--locale",
        "de"
      ],
      german.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );

    expect(germanCode).toBe(0);
    expect(german.stdout()).toContain("Abdeckung vollständig: Nein");
    expect(german.stdout()).toContain(
      "Bewertungsstatus: unvollständig [partial]"
    );
    expect(german.stdout()).toContain("Produktionsreife: Nicht bewertet");
    expect(german.stdout()).toContain("Bewertungsmodell: 2.0.0");
    expect(german.stdout()).toContain(
      "SEO [seo]: Nicht bewertet | nicht geprüft | Gewicht: 15"
    );
    expect(german.stdout()).toContain(
      `Regelpaket ${RULE_PACK_VERSION} enthält keine deterministischen Datenschutzregeln. Datenschutz wurde nicht geprüft.`
    );
    expect(german.stdout()).toContain(
      `Regelpaket ${RULE_PACK_VERSION} enthält keine deterministischen Codequalitätsregeln. Codequalität wurde nicht geprüft.`
    );
    expect(german.stdout()).not.toContain("Overall readiness:");
  });

  it("renders policy scores and the full gate decision in localized Markdown", async () => {
    const target = resolve(
      import.meta.dirname,
      "../../fixtures/secure/repository-security"
    );
    const english = capture();
    const englishCode = await runCli(
      ["scan", target, "--local", "--allow-partial", "--format", "markdown"],
      english.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );

    expect(englishCode).toBe(0);
    expect(english.stdout()).toContain("Readiness score: Not scored");
    expect(english.stdout()).toContain("Scoring policy: 2.0.0");
    expect(english.stdout()).toContain("## Category scores");
    expect(english.stdout()).toContain("## Launch gate decision");
    expect(english.stdout()).toContain("* Coverage complete: No");
    expect(english.stdout()).toContain("* Score status: partial");
    expect(english.stdout()).toContain(
      "* SEO [seo]: Not scored | not tested | weight: 15"
    );

    const german = capture();
    const germanCode = await runCli(
      [
        "scan",
        target,
        "--local",
        "--allow-partial",
        "--format",
        "markdown",
        "--locale",
        "de"
      ],
      german.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );

    expect(germanCode).toBe(0);
    expect(german.stdout()).toContain("Produktionsreife: Nicht bewertet");
    expect(german.stdout()).toContain("Bewertungsmodell: 2.0.0");
    expect(german.stdout()).toContain("## Kategoriebewertung");
    expect(german.stdout()).toContain("## Launch Gate Entscheidung");
    expect(german.stdout()).toContain("* Abdeckung vollständig: Nein");
    expect(german.stdout()).toContain(
      "* Bewertungsstatus: unvollständig [partial]"
    );
    expect(german.stdout()).toContain(
      "* SEO [seo]: Nicht bewertet | nicht geprüft | Gewicht: 15"
    );
    expect(german.stdout()).not.toContain("Readiness score:");
  });

  it("emits SARIF to an explicit CI artifact path", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-sarif-`);
    const target = resolve(
      import.meta.dirname,
      "../../fixtures/vulnerable/repository-security"
    );
    const artifact = resolve(temporary, "vybentis.sarif");
    const output = capture();
    const code = await runCli(
      [
        "scan",
        target,
        "--local",
        "--allow-partial",
        "--format",
        "sarif",
        "--output",
        artifact
      ],
      output.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );
    const sarif = JSON.parse(await readFile(artifact, "utf8")) as {
      version: string;
      runs: unknown[];
    };
    expect(code).toBe(1);
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);
  });

  it("uses exit code six when optional engines leave CI coverage partial", async () => {
    const output = capture();
    const unavailable: RepositoryToolRunner = {
      async run() {
        throw new Error("missing");
      }
    };
    const code = await runCli(
      [
        "scan",
        resolve(
          import.meta.dirname,
          "../../fixtures/secure/repository-security"
        ),
        "--local"
      ],
      output.io,
      { id: identityFactory(), toolRunner: unavailable }
    );
    expect(code).toBe(6);
  });

  it("reports the installed version when it differs from the expected one", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-tool-version-`);
    const output = capture();
    const completed = completedTools();
    const code = await runCli(
      ["scan", temporary, "--local", "--allow-partial", "--format", "json"],
      output.io,
      {
        id: identityFactory(),
        toolRunner: {
          async run(command, args, options) {
            return command === "gitleaks"
              ? { exitCode: 0, stdout: "7.0.0\n", stderr: "" }
              : completed.run(command, args, options);
          }
        }
      }
    );
    const report = JSON.parse(output.stdout()) as {
      scan: {
        target: string;
        coverage: Array<{ category: string; state: string; reason: string }>;
      };
      engines: Array<{
        engine: { name: string; version: string };
        coverage: string;
      }>;
    };
    expect(code).toBe(0);
    expect(
      report.engines.find(({ engine }) => engine.name === "gitleaks")
    ).toMatchObject({
      engine: { version: "7.0.0" },
      coverage: "incomplete",
      coverage_reason:
        "Gitleaks 7.0.0 is installed, but version 8.30.0 is required. It was not run."
    });
    expect(
      report.scan.coverage.find(({ category }) => category === "security")
    ).toMatchObject({
      state: "incomplete",
      reason: expect.stringContaining("Gitleaks 7.0.0 is installed")
    });
    expect(report.scan.target).toBe(`file:///${basename(temporary)}/`);
    expect(output.stdout()).not.toContain(tmpdir());
  });

  it("marks local coverage incomplete when a candidate source file is omitted", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-coverage-`);
    await writeFile(resolve(temporary, "oversized.ts"), "x".repeat(1_000_001));
    const output = capture();
    const code = await runCli(
      ["scan", temporary, "--local", "--allow-partial", "--format", "json"],
      output.io,
      { id: identityFactory(), toolRunner: completedTools() }
    );
    const report = JSON.parse(output.stdout()) as {
      scan: {
        state: string;
        coverage: Array<{ category: string; state: string; reason?: string }>;
      };
    };

    expect(code).toBe(0);
    expect(report.scan.state).toBe("partial");
    expect(report.scan.coverage).toContainEqual(
      expect.objectContaining({
        category: "security",
        state: "incomplete"
      })
    );
    expect(JSON.stringify(report.scan.coverage)).toContain(
      "candidate files larger than 1 MB"
    );
  });

  it("localizes omitted file coverage reasons", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-coverage-de-`);
    await writeFile(
      resolve(temporary, "binary.ts"),
      Buffer.from([0x63, 0x6f, 0x6e, 0x73, 0x74, 0x00, 0x78])
    );
    const output = capture();
    const code = await runCli(
      ["scan", temporary, "--local", "--format", "json", "--locale", "de"],
      output.io,
      { id: identityFactory(), toolRunner: completedTools() }
    );

    expect(code).toBe(6);
    expect(output.stdout()).toContain("Kandidatendateien mit NUL Bytes");
  });

  it("creates and validates the privacy preserving project configuration", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-init-`);
    const output = capture();
    await expect(runCli(["init", temporary], output.io)).resolves.toBe(0);
    const config = await readFile(resolve(temporary, ".vybentis.yml"), "utf8");
    expect(config).toContain("upload_source: false");
    expect(config).toContain("require_categories: []");
    expect((await loadCliConfig(temporary)).policy.require_categories).toEqual(
      []
    );

    await writeFile(resolve(temporary, ".vybentis.yml"), "version: 2\n");
    await expect(
      runCli(["scan", temporary, "--local"], output.io, {
        id: identityFactory(),
        toolRunner: completedTools()
      })
    ).resolves.toBe(2);
  });

  it("keeps the default local scan scope when initializing a project", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-init-scope-`);
    const rules = `rules_version = '2';
service cloud.firestore {
  match /{document=**} {
    allow read, write: if true;
  }
}
`;
    await writeFile(resolve(temporary, "firestore.rules"), rules);
    for (const directory of [
      "app",
      "api",
      "dist",
      ".next",
      "node_modules",
      ".git"
    ]) {
      await mkdir(resolve(temporary, directory));
      await writeFile(resolve(temporary, directory, "firestore.rules"), rules);
    }

    const scan = async () => {
      const output = capture();
      const code = await runCli(
        ["scan", temporary, "--local", "--allow-partial", "--format", "json"],
        output.io,
        {
          now: () => new Date("2026-08-23T20:00:00.000Z"),
          id: identityFactory(),
          toolRunner: completedTools()
        }
      );
      const report = JSON.parse(output.stdout()) as {
        scan: {
          findings: Array<{
            rule_id: string;
            evidence: Array<{ location?: string }>;
          }>;
        };
      };
      return {
        code,
        locations: report.scan.findings
          .filter((finding) => finding.rule_id === "SEC_FIREBASE_001")
          .flatMap((finding) =>
            finding.evidence.map((evidence) => evidence.location)
          )
          .sort()
      };
    };

    const before = await scan();
    expect(before).toEqual({
      code: 1,
      locations: [
        "api/firestore.rules:4",
        "app/firestore.rules:4",
        "firestore.rules:4"
      ]
    });

    await expect(runCli(["init", temporary], capture().io)).resolves.toBe(0);
    expect(await scan()).toEqual(before);
    expect((await loadCliConfig(temporary)).repository).toEqual({
      include: [],
      exclude: ["dist/**", ".next/**"]
    });
  });

  it("honors repository include and exclude patterns", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-patterns-`);
    await writeFile(
      resolve(temporary, ".vybentis.yml"),
      `version: 1\nrepository:\n  include:\n    - src/**\n  exclude:\n    - src/ignored.ts\n`
    );
    await mkdir(resolve(temporary, "src"));
    await writeFile(
      resolve(temporary, "src", "included.ts"),
      'const apiKey = "sk_test_fixturevalue1234567890";\n' // gitleaks:allow synthetic scanner fixture
    );
    await writeFile(
      resolve(temporary, "src", "ignored.ts"),
      'const apiKey = "sk_test_fixturevalue1234567890";\n' // gitleaks:allow synthetic scanner fixture
    );
    await writeFile(
      resolve(temporary, "outside.ts"),
      'const apiKey = "sk_test_fixturevalue1234567890";\n' // gitleaks:allow synthetic scanner fixture
    );
    const output = capture();
    await runCli(
      ["scan", temporary, "--local", "--allow-partial", "--format", "json"],
      output.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );
    const report = JSON.parse(output.stdout()) as {
      scan: { findings: Array<{ evidence: Array<{ location?: string }> }> };
    };
    expect(
      report.scan.findings.flatMap((item) =>
        item.evidence.map((evidence) => evidence.location)
      )
    ).toEqual(["src/included.ts:1"]);
  });

  it("uses the normalized configured URL as the local report target without fetching it", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-target-`);
    await writeFile(
      resolve(temporary, ".vybentis.yml"),
      "version: 1\ntargets:\n  url: https://EXAMPLE.com/product#details\n"
    );
    const output = capture();
    const code = await runCli(
      ["scan", temporary, "--local", "--allow-partial", "--format", "json"],
      output.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );
    const report = JSON.parse(output.stdout()) as {
      scan: { target: string };
    };
    expect(code).toBe(0);
    expect(report.scan.target).toBe("https://example.com/product");

    await writeFile(
      resolve(temporary, ".vybentis.yml"),
      "version: 1\ntargets:\n  url: file:///tmp/repository\n"
    );
    const invalid = capture();
    await expect(
      runCli(["scan", temporary, "--local", "--locale", "de"], invalid.io, {
        id: identityFactory(),
        toolRunner: completedTools()
      })
    ).resolves.toBe(2);
    expect(invalid.stderr()).toContain(
      "Die Konfiguration in .vybentis.yml ist ungültig."
    );
  });

  it("fails required categories even when general partial coverage is allowed", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-required-coverage-`);
    await writeFile(
      resolve(temporary, ".vybentis.yml"),
      "version: 1\npolicy:\n  fail_on: high\n  require_categories:\n    - seo\n"
    );
    const output = capture();
    const code = await runCli(
      [
        "scan",
        temporary,
        "--local",
        "--allow-partial",
        "--locale",
        "de",
        "--format",
        "json"
      ],
      output.io,
      { id: identityFactory(), toolRunner: completedTools() }
    );
    const report = JSON.parse(output.stdout()) as {
      scan: {
        coverage: Array<{ category: string; state: string; reason?: string }>;
      };
    };
    expect(code).toBe(6);
    expect(output.stderr()).toContain(
      "Erforderliche lokale Abdeckung fehlt oder ist unvollständig: seo."
    );
    expect(report.scan.coverage).toContainEqual(
      expect.objectContaining({ category: "seo", state: "not_tested" })
    );
  });

  it("does not let allow-partial override an incomplete required category", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-required-engine-`);
    await writeFile(
      resolve(temporary, ".vybentis.yml"),
      "version: 1\npolicy:\n  require_categories:\n    - security\n"
    );
    const unavailable: RepositoryToolRunner = {
      async run() {
        throw new Error("missing");
      }
    };
    const output = capture();
    const code = await runCli(
      ["scan", temporary, "--local", "--allow-partial"],
      output.io,
      { id: identityFactory(), toolRunner: unavailable }
    );
    expect(code).toBe(6);
    expect(output.stderr()).toContain(
      "Required local coverage is missing or incomplete: security."
    );
  });

  it("filters first party and external tool findings before policy and output", async () => {
    temporary = await mkdtemp(`${tmpdir()}/vybentis-cli-rule-filter-`);
    await mkdir(resolve(temporary, "src"));
    await writeFile(
      resolve(temporary, "src", "ai.ts"),
      'openai.responses.create({ model: "fixture", input });\n'
    );
    await writeFile(
      resolve(temporary, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "node_modules/fixture-dependency": { version: "1.0.0" }
        }
      })
    );
    await writeFile(
      resolve(temporary, ".vybentis.yml"),
      `version: 1
include_rules:
  - REL_AICOST_001
  - DEP_VULN_001
  - SEC_STATIC_001
exclude_rules:
  - SEC_STATIC_001
policy:
  fail_on: critical
  require_categories:
    - security
`
    );
    const output = capture();
    const code = await runCli(
      ["scan", temporary, "--local", "--allow-partial", "--format", "json"],
      output.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: toolsWithFindings()
      }
    );
    const report = JSON.parse(output.stdout()) as {
      scan: { findings: Array<{ rule_id: string }> };
    };
    expect(code).toBe(0);
    expect(report.scan.findings.map(({ rule_id }) => rule_id).sort()).toEqual([
      "DEP_VULN_001",
      "REL_AICOST_001"
    ]);
  });

  it("requires explicit local mode and rejects URL input without invoking tools", async () => {
    let calls = 0;
    const runner: RepositoryToolRunner = {
      async run() {
        calls += 1;
        throw new Error("must_not_run");
      }
    };
    const target = resolve(
      import.meta.dirname,
      "../../fixtures/secure/repository-security"
    );
    const withoutLocal = capture();
    await expect(
      runCli(["scan", target], withoutLocal.io, { toolRunner: runner })
    ).resolves.toBe(2);
    expect(withoutLocal.stderr()).toContain("Add --local to the command");

    const urlInput = capture();
    await expect(
      runCli(["scan", "https://example.com", "--local"], urlInput.io, {
        toolRunner: runner
      })
    ).resolves.toBe(2);
    expect(urlInput.stderr()).toContain("accepts a repository path, not a URL");

    const quickProfile = capture();
    await expect(
      runCli(
        ["scan", target, "--local", "--profile", "quick"],
        quickProfile.io,
        { toolRunner: runner }
      )
    ).resolves.toBe(2);
    expect(quickProfile.stderr()).toContain(
      "Only the complete local profile is supported."
    );
    expect(calls).toBe(0);
  });

  it("streams JSON Lines as individually parseable records", async () => {
    const output = capture();
    const code = await runCli(
      [
        "scan",
        resolve(
          import.meta.dirname,
          "../../fixtures/secure/repository-security"
        ),
        "--local",
        "--allow-partial",
        "--format",
        "jsonl"
      ],
      output.io,
      {
        now: () => new Date("2026-08-23T20:00:00.000Z"),
        id: identityFactory(),
        toolRunner: completedTools()
      }
    );
    const writes = output.stdoutWrites();
    const records = writes.map((write) => {
      expect(write.endsWith("\n")).toBe(true);
      expect(write.trim().split("\n")).toHaveLength(1);
      return JSON.parse(write) as {
        type: string;
        profile?: string;
        locale?: string;
        state?: string;
        launch_gate_decision?: {
          gate: string;
          coverage_complete: boolean;
        };
        scoring_policy_version?: string;
        scores?: {
          policy_version: string;
          status: string;
          overall: number | null;
          categories: unknown[];
        };
      };
    });
    expect(code).toBe(0);
    expect(records.filter(({ type }) => type === "engine")).toHaveLength(4);
    expect(records.at(-1)).toMatchObject({
      type: "summary",
      profile: "complete",
      locale: "en",
      state: "partial",
      launch_gate_decision: {
        gate: "review",
        coverage_complete: false
      },
      scoring_policy_version: "2.0.0",
      scores: {
        policy_version: "2.0.0",
        status: "partial",
        overall: null
      }
    });
    expect(records.at(-1)?.scores?.categories).toHaveLength(8);
  });

  it("validates every doctor tool against its exact expected version output", async () => {
    const argumentsByCommand = new Map<string, readonly string[]>();
    const versions: Readonly<Record<string, string>> = {
      gitleaks: "gitleaks version 8.30.0",
      "osv-scanner": "osv-scanner version: 2.5.1",
      opengrep: "1.27.1"
    };
    const runner: RepositoryToolRunner = {
      async run(command, args) {
        argumentsByCommand.set(command, args);
        return { exitCode: 0, stdout: versions[command] ?? "", stderr: "" };
      }
    };
    const output = capture();
    await expect(
      runCli(["doctor"], output.io, { toolRunner: runner })
    ).resolves.toBe(0);
    expect(argumentsByCommand.get("gitleaks")).toEqual(["version"]);
    expect(argumentsByCommand.get("osv-scanner")).toEqual(["--version"]);
    expect(argumentsByCommand.get("opengrep")).toEqual(["--version"]);
    expect(output.stdout()).toContain("gitleaks: available (8.30.0)");
  });

  it("distinguishes doctor version, exit and missing executable failures in German", async () => {
    const runner: RepositoryToolRunner = {
      async run(command) {
        if (command === "gitleaks") {
          return { exitCode: 0, stdout: "gitleaks 8.29.0", stderr: "" };
        }
        if (command === "osv-scanner") {
          return { exitCode: 2, stdout: "", stderr: "broken" };
        }
        throw Object.assign(new Error("not found"), { code: "ENOENT" });
      }
    };
    const output = capture();
    await expect(
      runCli(["doctor", "--locale", "de"], output.io, {
        toolRunner: runner
      })
    ).resolves.toBe(5);
    expect(output.stdout()).toContain(
      "gitleaks: falsche Version, erwartet 8.30.0, erkannt 8.29.0"
    );
    expect(output.stdout()).toContain(
      "osv-scanner: Ausführung mit Exitcode 2 fehlgeschlagen"
    );
    expect(output.stdout()).toContain(
      "opengrep: ausführbare Datei nicht gefunden"
    );
  });

  it("rejects a successful doctor command with unrecognized version output", async () => {
    const runner: RepositoryToolRunner = {
      async run(command) {
        const output: Readonly<Record<string, string>> = {
          gitleaks: "gitleaks version unknown",
          "osv-scanner": "osv-scanner 2.5.1",
          opengrep: "opengrep 1.27.1"
        };
        return { exitCode: 0, stdout: output[command] ?? "", stderr: "" };
      }
    };
    const output = capture();
    await expect(
      runCli(["doctor"], output.io, { toolRunner: runner })
    ).resolves.toBe(5);
    expect(output.stdout()).toContain(
      "gitleaks: unrecognized version output, expected 8.30.0"
    );
  });

  it("provides localized help", async () => {
    const output = capture();
    await expect(runCli(["--help", "--locale", "de"], output.io)).resolves.toBe(
      0
    );
    expect(output.stdout()).toContain("Verwendung:");
    expect(output.stdout()).toContain("Scan Optionen:");
  });
});
