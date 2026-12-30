#!/usr/bin/env node

import { randomUUID } from "node:crypto";
import { realpathSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import {
  RULE_PACK_VERSION,
  type Locale,
  type Severity
} from "@vybentis/contracts";
import { startMcpStdio } from "@vybentis/mcp";
import {
  probeRepositoryTool,
  processToolRunner,
  repositoryTools,
  type RepositoryTool,
  type RepositoryToolProbe,
  type RepositoryToolRunner
} from "@vybentis/scanner-core";

import { initialConfig, loadCliConfig } from "./config.js";
import { scanLocalRepository } from "./local-scan.js";
import { writePrivateOutput } from "./private-output.js";
import {
  outputFormats,
  renderLocalScan,
  renderLocalScanJsonLines,
  type OutputFormat
} from "./output.js";

export * from "./config.js";
export * from "./local-scan.js";
export * from "./output.js";

export type CliIo = Readonly<{
  stdout(value: string): void;
  stderr(value: string): void;
}>;

export type CliDependencies = Readonly<{
  now?: () => Date;
  id?: () => string;
  toolRunner?: RepositoryToolRunner;
}>;

const help: Readonly<Record<Locale, string>> = {
  en: `Vybentis CLI 0.1.0

Usage:
  vybentis init [path]
  vybentis scan [path] --local [--format human|json|jsonl|markdown|sarif]
  vybentis doctor
  vybentis mcp serve

Scan options:
  --output <file>       Write output to a file
  --fail-on <severity>  info, low, medium, high or critical
  --allow-partial       Permit a partial local Complete assessment
  --locale <locale>     en or de
`,
  de: `Vybentis CLI 0.1.0

Verwendung:
  vybentis init [Pfad]
  vybentis scan [Pfad] --local [--format human|json|jsonl|markdown|sarif]
  vybentis doctor
  vybentis mcp serve

Scan Optionen:
  --output <Datei>      Ausgabe in eine Datei schreiben
  --fail-on <Stufe>     info, low, medium, high oder critical
  --allow-partial       Eine unvollständige lokale Complete Bewertung zulassen
  --locale <Sprache>    en oder de
`
};

const cliText = {
  en: {
    localRequired:
      "This CLI scans local projects only. Add --local to the command, for example: vybentis scan . --local",
    localPathRequired:
      "--local accepts a repository path, not a URL. Configure targets.url only as the report target.",
    unsupportedProfile: "Only the complete local profile is supported.",
    unsupportedFormat: "Unsupported output format.",
    invalidSeverity: "Invalid --fail-on severity.",
    invalidConfig: "The .vybentis.yml configuration is invalid.",
    unsafeOutput:
      "The output path must be a regular file in a directory without symbolic links.",
    requiredCoverage: (categories: readonly string[]) =>
      `Required local coverage is missing or incomplete: ${categories.join(", ")}.`,
    optionOnlyForScan: "--local is supported only by the scan command.",
    tooManyScanArguments: "Usage: vybentis scan [path] --local",
    doctorFirstParty: `Vybentis first party repository rules: available (${RULE_PACK_VERSION})`,
    doctorAvailable: (command: string, version: string) =>
      `${command}: available (${version})`,
    doctorMismatch: (command: string, expected: string, observed: string) =>
      `${command}: version mismatch, expected ${expected}, observed ${observed}`,
    doctorVersionMissing: (command: string, expected: string) =>
      `${command}: unrecognized version output, expected ${expected}`,
    doctorExitFailure: (command: string, exitCode: number) =>
      `${command}: execution failed with exit code ${exitCode}`,
    doctorMissing: (command: string) => `${command}: executable not found`,
    doctorExecutionError: (command: string) =>
      `${command}: executable could not be checked`
  },
  de: {
    localRequired:
      "Diese CLI scannt nur lokale Projekte. Ergänzen Sie --local im Befehl, zum Beispiel: vybentis scan . --local",
    localPathRequired:
      "--local akzeptiert einen Repository Pfad und keine URL. Konfigurieren Sie targets.url nur als Berichtsziel.",
    unsupportedProfile: "Nur das vollständige lokale Profil wird unterstützt.",
    unsupportedFormat: "Nicht unterstütztes Ausgabeformat.",
    invalidSeverity: "Ungültiger Schweregrad für --fail-on.",
    invalidConfig: "Die Konfiguration in .vybentis.yml ist ungültig.",
    unsafeOutput:
      "Der Ausgabepfad muss eine reguläre Datei in einem Verzeichnis ohne symbolische Links sein.",
    requiredCoverage: (categories: readonly string[]) =>
      `Erforderliche lokale Abdeckung fehlt oder ist unvollständig: ${categories.join(", ")}.`,
    optionOnlyForScan: "--local wird nur vom Scan Befehl unterstützt.",
    tooManyScanArguments: "Verwendung: vybentis scan [Pfad] --local",
    doctorFirstParty: `Vybentis eigene Repository Regeln: verfügbar (${RULE_PACK_VERSION})`,
    doctorAvailable: (command: string, version: string) =>
      `${command}: verfügbar (${version})`,
    doctorMismatch: (command: string, expected: string, observed: string) =>
      `${command}: falsche Version, erwartet ${expected}, erkannt ${observed}`,
    doctorVersionMissing: (command: string, expected: string) =>
      `${command}: Versionsausgabe nicht erkannt, erwartet ${expected}`,
    doctorExitFailure: (command: string, exitCode: number) =>
      `${command}: Ausführung mit Exitcode ${exitCode} fehlgeschlagen`,
    doctorMissing: (command: string) =>
      `${command}: ausführbare Datei nicht gefunden`,
    doctorExecutionError: (command: string) =>
      `${command}: ausführbare Datei konnte nicht geprüft werden`
  }
} as const;

function validSeverity(value: string | undefined): value is Severity {
  return ["info", "low", "medium", "high", "critical"].includes(value ?? "");
}

function validFormat(value: string | undefined): value is OutputFormat {
  return outputFormats.includes(value as OutputFormat);
}

function doctorLine(
  { command, expectedVersion }: RepositoryTool,
  probe: RepositoryToolProbe,
  copy: (typeof cliText)[Locale]
): string {
  switch (probe.state) {
    case "matched":
      return copy.doctorAvailable(command, expectedVersion);
    case "mismatched":
      return copy.doctorMismatch(command, expectedVersion, probe.version);
    case "unrecognized":
      return copy.doctorVersionMissing(command, expectedVersion);
    case "exit_failure":
      return copy.doctorExitFailure(command, probe.exitCode);
    case "missing":
      return copy.doctorMissing(command);
    default:
      return copy.doctorExecutionError(command);
  }
}

async function doctor(
  io: CliIo,
  runner: RepositoryToolRunner,
  locale: Locale
): Promise<number> {
  const copy = cliText[locale];
  let unavailable = false;
  io.stdout(`${copy.doctorFirstParty}\n`);
  for (const tool of Object.values(repositoryTools)) {
    const probe = await probeRepositoryTool(tool, runner, process.cwd());
    if (probe.state !== "matched") unavailable = true;
    io.stdout(`${doctorLine(tool, probe, copy)}\n`);
  }
  return unavailable ? 5 : 0;
}

export async function runCli(
  args: readonly string[],
  io: CliIo = {
    stdout: (value) => process.stdout.write(value),
    stderr: (value) => process.stderr.write(value)
  },
  dependencies: CliDependencies = {}
): Promise<number> {
  let parsed: ReturnType<typeof parseArgs>;
  try {
    parsed = parseArgs({
      args: [...args],
      allowPositionals: true,
      strict: true,
      options: {
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
        local: { type: "boolean", default: false },
        profile: { type: "string" },
        format: { type: "string", short: "f", default: "human" },
        output: { type: "string", short: "o" },
        "fail-on": { type: "string" },
        "allow-partial": { type: "boolean", default: false },
        locale: { type: "string", default: "en" }
      }
    });
  } catch (error) {
    io.stderr(
      `${error instanceof Error ? error.message : "Invalid arguments"}\n`
    );
    return 2;
  }
  const values = parsed.values as {
    help?: boolean;
    version?: boolean;
    local: boolean;
    profile?: string;
    format: string;
    output?: string;
    "fail-on"?: string;
    "allow-partial": boolean;
    locale: string;
  };
  if (values.version) {
    io.stdout("0.1.0\n");
    return 0;
  }
  const requestedLocale: Locale = values.locale === "de" ? "de" : "en";
  if (values.help || parsed.positionals.length === 0) {
    io.stdout(help[requestedLocale]);
    return 0;
  }
  if (values.locale !== "en" && values.locale !== "de") {
    io.stderr("Locale must be en or de.\n");
    return 2;
  }
  const locale = values.locale;
  const copy = cliText[locale];
  const command = parsed.positionals[0];
  if (values.local && command !== "scan") {
    io.stderr(`${copy.optionOnlyForScan}\n`);
    return 2;
  }
  if (command === "init") {
    const root = resolve(parsed.positionals[1] ?? ".");
    try {
      await writeFile(resolve(root, ".vybentis.yml"), initialConfig, {
        encoding: "utf8",
        flag: "wx",
        mode: 0o600
      });
      io.stdout(`Created ${resolve(root, ".vybentis.yml")}\n`);
      return 0;
    } catch (error) {
      io.stderr(
        `Could not create .vybentis.yml: ${error instanceof Error ? error.message : "unknown error"}\n`
      );
      return 2;
    }
  }
  if (command === "doctor") {
    return doctor(io, dependencies.toolRunner ?? processToolRunner, locale);
  }
  if (command === "mcp") {
    if (parsed.positionals[1] !== "serve") {
      io.stderr("Usage: vybentis mcp serve\n");
      return 2;
    }
    try {
      startMcpStdio();
      return 0;
    } catch (error) {
      io.stderr(
        `Could not start MCP: ${error instanceof Error ? error.message : "invalid configuration"}\n`
      );
      return 2;
    }
  }
  if (command !== "scan") {
    io.stderr(`Unknown command: ${command}\n`);
    return 2;
  }
  if (parsed.positionals.length > 2) {
    io.stderr(`${copy.tooManyScanArguments}\n`);
    return 2;
  }
  if (!values.local) {
    io.stderr(`${copy.localRequired}\n`);
    return 2;
  }
  const path = parsed.positionals[1] ?? ".";
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) {
    io.stderr(`${copy.localPathRequired}\n`);
    return 2;
  }
  const root = resolve(path);
  if (values.profile && values.profile !== "complete") {
    io.stderr(`${copy.unsupportedProfile}\n`);
    return 2;
  }
  if (!validFormat(values.format)) {
    io.stderr(`${copy.unsupportedFormat}\n`);
    return 2;
  }
  if (values["fail-on"] !== undefined && !validSeverity(values["fail-on"])) {
    io.stderr(`${copy.invalidSeverity}\n`);
    return 2;
  }
  try {
    const config = await loadCliConfig(root);
    const failOn = values["fail-on"];
    const effectiveConfig = failOn
      ? {
          ...config,
          policy: {
            ...config.policy,
            fail_on: failOn as Severity,
            require_categories: config.policy?.require_categories ?? [
              "security"
            ]
          }
        }
      : config;
    const id = dependencies.id ?? randomUUID;
    const now = (dependencies.now?.() ?? new Date()).toISOString();
    const result = await scanLocalRepository({
      root,
      config: effectiveConfig,
      locale,
      now,
      scanId: id(),
      projectId: id(),
      entitlementId: id(),
      findingId: id,
      ...(dependencies.toolRunner
        ? { toolRunner: dependencies.toolRunner }
        : {})
    });
    const format = values.format as OutputFormat;
    if (values.output) {
      const outputPath = await writePrivateOutput(
        values.output,
        renderLocalScan(result, format)
      );
      if (format !== "json" && format !== "jsonl") {
        io.stdout(`Wrote ${outputPath}\n`);
      }
    } else if (format === "jsonl") {
      for (const line of renderLocalScanJsonLines(result)) {
        io.stdout(`${line}\n`);
      }
    } else {
      io.stdout(renderLocalScan(result, format));
    }
    if (result.requiredCoverageMissing.length > 0) {
      io.stderr(`${copy.requiredCoverage(result.requiredCoverageMissing)}\n`);
      return 6;
    }
    if (result.partial && !values["allow-partial"]) return 6;
    return result.failedPolicy ? 1 : 0;
  } catch (error) {
    if (error instanceof Error && error.message === "vybentis_config_invalid") {
      io.stderr(`${copy.invalidConfig}\n`);
      return 2;
    }
    if (
      error instanceof Error &&
      error.message.startsWith("vybentis_output_")
    ) {
      io.stderr(`${copy.unsafeOutput}\n`);
      return 2;
    }
    io.stderr(`${error instanceof Error ? error.message : "Scan failed"}\n`);
    return 5;
  }
}

if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
) {
  process.exitCode = await runCli(process.argv.slice(2));
}
