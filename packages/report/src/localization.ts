import {
  RULE_PACK_VERSION,
  type CategoryCoverage,
  type FindingApi,
  type Locale,
  type ScanState
} from "@vybentis/contracts";

type CoverageState = CategoryCoverage["state"];
type Category = CategoryCoverage["category"];
type Severity = FindingApi["severity"];
type Confidence = FindingApi["confidence"];
type CheckScope = "public_url" | "repository";

const scanStateCopy: Readonly<
  Record<Locale, Readonly<Record<ScanState, string>>>
> = {
  en: {
    created: "Created",
    validating: "Validating",
    queued: "Queued",
    running: "Running",
    normalizing: "Normalizing",
    scoring: "Scoring",
    reporting: "Reporting",
    completed: "Completed",
    partial: "Partial",
    cancelled: "Cancelled",
    failed: "Failed",
    expired: "Expired"
  },
  de: {
    created: "Erstellt",
    validating: "Wird validiert",
    queued: "Eingereiht",
    running: "Läuft",
    normalizing: "Wird normalisiert",
    scoring: "Wird bewertet",
    reporting: "Berichterstellung",
    completed: "Abgeschlossen",
    partial: "Teilweise",
    cancelled: "Abgebrochen",
    failed: "Fehlgeschlagen",
    expired: "Abgelaufen"
  }
};

const categoryCopy: Readonly<
  Record<Locale, Readonly<Record<Category, string>>>
> = {
  en: {
    security: "Security",
    privacy: "Privacy and trust",
    reliability: "Reliability",
    seo: "SEO",
    ai_readiness: "AI readiness",
    accessibility: "Accessibility",
    performance: "Performance",
    code_quality: "Code quality"
  },
  de: {
    security: "Sicherheit",
    privacy: "Datenschutz und Vertrauen",
    reliability: "Zuverlässigkeit",
    seo: "SEO",
    ai_readiness: "KI Bereitschaft",
    accessibility: "Barrierefreiheit",
    performance: "Performance",
    code_quality: "Codequalität"
  }
};

const coverageCopy: Readonly<
  Record<Locale, Readonly<Record<CoverageState, string>>>
> = {
  en: {
    completed: "Completed",
    blocked: "Blocked",
    incomplete: "Incomplete",
    not_tested: "Not tested",
    not_applicable: "Not applicable"
  },
  de: {
    completed: "Abgeschlossen",
    blocked: "Blockiert",
    incomplete: "Unvollständig",
    not_tested: "Nicht geprüft",
    not_applicable: "Nicht anwendbar"
  }
};

const checkScopeCopy: Readonly<
  Record<Locale, Readonly<Record<CheckScope, string>>>
> = {
  en: {
    public_url: "Public URL",
    repository: "Repository"
  },
  de: {
    public_url: "Öffentliche URL",
    repository: "Repository"
  }
};

const severityCopy: Readonly<
  Record<Locale, Readonly<Record<Severity, string>>>
> = {
  en: {
    info: "Informational",
    low: "Low",
    medium: "Medium",
    high: "High",
    critical: "Critical"
  },
  de: {
    info: "Information",
    low: "Niedrig",
    medium: "Mittel",
    high: "Hoch",
    critical: "Kritisch"
  }
};

const confidenceCopy: Readonly<
  Record<Locale, Readonly<Record<Confidence, string>>>
> = {
  en: {
    low: "Low",
    medium: "Medium",
    high: "High",
    confirmed: "Confirmed"
  },
  de: {
    low: "Niedrig",
    medium: "Mittel",
    high: "Hoch",
    confirmed: "Bestätigt"
  }
};

const evidenceKindCopy: Readonly<
  Record<Locale, Readonly<Record<string, string>>>
> = {
  en: {
    header: "HTTP header",
    http_header: "HTTP header",
    http_response_header: "HTTP response header",
    http_transport: "HTTP transport",
    http_cookie_policy: "Cookie policy",
    http_cors_policy: "CORS policy",
    html_metadata: "HTML metadata",
    indexing_directive: "Indexing directive",
    html_structure: "HTML structure",
    robots_txt: "robots.txt",
    sitemap: "Sitemap",
    structured_data: "Structured data",
    server_rendered_content: "Server rendered content",
    llms_txt: "llms.txt",
    lighthouse_category: "Lighthouse category",
    lighthouse_metric: "Lighthouse metric",
    axe_summary: "axe summary",
    dom_mixed_content: "Mixed DOM content",
    browser_page_error: "Browser page error",
    browser_resource_failure: "Browser resource failure",
    mobile_layout: "Mobile layout",
    passive_api_surface: "Passively observed API surface",
    frontend_secret: "Frontend secret signal",
    public_source_map: "Public source map",
    repository_source: "Repository source file",
    repository_tool_result: "Repository tool result",
    repository_env_assignment: "Repository environment assignment",
    dependency_coordinate: "Exact dependency coordinate",
    vulnerability_identifier: "Vulnerability identifier",
    vulnerability_cvss: "CVSS severity signal",
    vulnerability_epss: "EPSS exploitation probability",
    vulnerability_cisa_kev: "CISA known exploitation signal",
    vulnerability_public_reachability: "Public reachability",
    vulnerability_evidence_quality: "Evidence quality"
  },
  de: {
    header: "HTTP Header",
    http_header: "HTTP Header",
    http_response_header: "HTTP Antwort Header",
    http_transport: "HTTP Transport",
    http_cookie_policy: "Cookie Richtlinie",
    http_cors_policy: "CORS Richtlinie",
    html_metadata: "HTML Metadaten",
    indexing_directive: "Indexierungsanweisung",
    html_structure: "HTML Struktur",
    robots_txt: "robots.txt",
    sitemap: "Sitemap",
    structured_data: "Strukturierte Daten",
    server_rendered_content: "Serverseitig gerenderter Inhalt",
    llms_txt: "llms.txt",
    lighthouse_category: "Lighthouse Kategorie",
    lighthouse_metric: "Lighthouse Metrik",
    axe_summary: "axe Zusammenfassung",
    dom_mixed_content: "Gemischte DOM Inhalte",
    browser_page_error: "Browser Seitenfehler",
    browser_resource_failure: "Browser Ressourcenfehler",
    mobile_layout: "Mobiles Layout",
    passive_api_surface: "Passiv beobachtete API Oberfläche",
    frontend_secret: "Frontend Secret Signal",
    public_source_map: "Öffentliche Source Map",
    repository_source: "Repository Quelldatei",
    repository_tool_result: "Repository Tool Ergebnis",
    repository_env_assignment: "Repository Umgebungsvariable",
    dependency_coordinate: "Exakte Abhängigkeitskoordinate",
    vulnerability_identifier: "Schwachstellenkennung",
    vulnerability_cvss: "CVSS Schweregradsignal",
    vulnerability_epss: "EPSS Ausnutzungswahrscheinlichkeit",
    vulnerability_cisa_kev: "CISA Signal für bekannte Ausnutzung",
    vulnerability_public_reachability: "Öffentliche Erreichbarkeit",
    vulnerability_evidence_quality: "Evidenzqualität"
  }
};

const categoryAliases = new Map<string, Category>([
  ["security", "security"],
  ["privacy", "privacy"],
  ["reliability", "reliability"],
  ["seo", "seo"],
  ["ai_readiness", "ai_readiness"],
  ["accessibility", "accessibility"],
  ["performance", "performance"],
  ["code_quality", "code_quality"],
  ["Security", "security"],
  ["Privacy and trust", "privacy"],
  ["Reliability", "reliability"],
  ["AI readiness", "ai_readiness"],
  ["Accessibility", "accessibility"],
  ["Performance", "performance"],
  ["Code quality", "code_quality"],
  ["Sicherheit", "security"],
  ["Datenschutz und Vertrauen", "privacy"],
  ["Zuverlässigkeit", "reliability"],
  ["KI Bereitschaft", "ai_readiness"],
  ["Barrierefreiheit", "accessibility"],
  ["Codequalität", "code_quality"]
]);

const fixedGermanReasons: ReadonlyArray<readonly [string, string]> = [
  ["No repository connected.", "Kein Repository verbunden."],
  [
    "No repository was connected, so repository-backed code scope was not tested.",
    "Es wurde kein Repository verbunden. Der repositorygestützte Codeumfang wurde deshalb nicht geprüft."
  ],
  [
    `Rule Pack ${RULE_PACK_VERSION} contains no deterministic privacy rules. Privacy was not tested.`,
    `Regelpaket ${RULE_PACK_VERSION} enthält keine deterministischen Datenschutzregeln. Datenschutz wurde nicht geprüft.`
  ],
  [
    `Rule Pack ${RULE_PACK_VERSION} contains no deterministic code quality rules. Code quality was not tested.`,
    `Regelpaket ${RULE_PACK_VERSION} enthält keine deterministischen Codequalitätsregeln. Codequalität wurde nicht geprüft.`
  ],
  [
    "All installed local security engines completed.",
    "Alle installierten lokalen Security Engines wurden vollständig ausgeführt."
  ],
  [
    "Vybentis local reliability rules completed.",
    "Die lokalen Vybentis Reliability Regeln wurden vollständig ausgeführt."
  ],
  [
    "Shared scan time budget exhausted.",
    "Das gemeinsame Scanzeitbudget wurde aufgebraucht."
  ],
  [
    "Gitleaks did not complete.",
    "Gitleaks wurde nicht vollständig ausgeführt."
  ],
  [
    "Gitleaks could not be executed.",
    "Gitleaks konnte nicht ausgeführt werden."
  ],
  [
    "OSV Scanner did not complete.",
    "OSV Scanner wurde nicht vollständig ausgeführt."
  ],
  [
    "OSV Scanner found no supported dependency packages. Dependency coverage is incomplete.",
    "OSV Scanner hat keine unterstützten Abhängigkeitspakete gefunden. Die Abhängigkeitsprüfung ist unvollständig."
  ],
  [
    "OSV Scanner reported a tool error. Dependency coverage is incomplete.",
    "OSV Scanner hat einen Werkzeugfehler gemeldet. Die Abhängigkeitsprüfung ist unvollständig."
  ],
  [
    "OSV Scanner reported a general tool error (exit code 127). Dependency coverage is incomplete.",
    "OSV Scanner hat einen allgemeinen Werkzeugfehler (Exitcode 127) gemeldet. Die Abhängigkeitsprüfung ist unvollständig."
  ],
  [
    "OSV Scanner exceeded the isolated time limit. Dependency coverage is incomplete.",
    "OSV Scanner hat das isolierte Zeitlimit überschritten. Die Abhängigkeitsprüfung ist unvollständig."
  ],
  [
    "OSV Scanner exceeded the output limit. Dependency coverage is incomplete.",
    "OSV Scanner hat das Ausgabelimit überschritten. Die Abhängigkeitsprüfung ist unvollständig."
  ],
  [
    "OSV Scanner could not be executed.",
    "OSV Scanner konnte nicht ausgeführt werden."
  ],
  [
    "Opengrep did not complete.",
    "Opengrep wurde nicht vollständig ausgeführt."
  ],
  [
    "Opengrep could not be executed.",
    "Opengrep konnte nicht ausgeführt werden."
  ],
  [
    "Local repository mode does not fetch the live URL evidence required for this category.",
    "Der lokale Repository Modus ruft die für diese Kategorie erforderliche Live URL Evidenz nicht ab."
  ],
  ["engine unavailable", "Engine nicht verfügbar"],
  ["unspecified reason", "nicht angegebener Grund"],
  ["scanner_file_count_limit", "Scanner Dateianzahllimit erreicht"],
  ["scanner_file_size_limit", "Scanner Dateigrößenlimit erreicht"],
  ["scanner_total_byte_limit", "Scanner Gesamtbytelimit erreicht"],
  ["scanner_binary_content", "binärer Dateiinhalt"]
];

export function reportCategoryLabel(
  category: Category,
  locale: Locale
): string {
  return categoryCopy[locale][category];
}

export function reportScanStateLabel(state: ScanState, locale: Locale): string {
  return scanStateCopy[locale][state];
}

export function reportCoverageLabel(
  state: CoverageState,
  locale: Locale
): string {
  return coverageCopy[locale][state];
}

export function reportCheckScopeLabel(
  scope: CheckScope,
  locale: Locale
): string {
  return checkScopeCopy[locale][scope];
}

export function reportSeverityLabel(
  severity: Severity,
  locale: Locale
): string {
  return severityCopy[locale][severity];
}

export function reportConfidenceLabel(
  confidence: Confidence,
  locale: Locale
): string {
  return confidenceCopy[locale][confidence];
}

export function reportEvidenceKindLabel(kind: string, locale: Locale): string {
  return evidenceKindCopy[locale][kind] ?? kind.replaceAll("_", " ");
}

export function localizeCoverageReason(reason: string, locale: Locale): string {
  if (
    [
      "completed",
      "blocked",
      "incomplete",
      "not_tested",
      "not_applicable"
    ].includes(reason)
  ) {
    return reportCoverageLabel(reason as CoverageState, locale).toLowerCase();
  }
  if (locale === "en") return reason;

  let localized = reason;
  for (const [english, german] of fixedGermanReasons) {
    localized = localized.replaceAll(english, german);
  }

  localized = localized
    .replace(
      /One or more local security engines did not complete: (.+)/g,
      "Mindestens eine lokale Security Engine wurde nicht vollständig ausgeführt: $1"
    )
    .replace(
      /Vybentis local reliability rules did not complete: (.+)/g,
      "Die lokalen Vybentis Reliability Regeln wurden nicht vollständig ausgeführt: $1"
    )
    .replace(
      /(Gitleaks|OSV Scanner|Opengrep) is not installed\./g,
      "$1 ist nicht installiert."
    )
    .replace(
      /(Gitleaks|OSV Scanner|Opengrep) (\S+) is installed, but version (\S+) is required\. It was not run\./g,
      "$1 $2 ist installiert, erforderlich ist aber Version $3. Es wurde nicht ausgeführt."
    )
    .replace(
      /(Gitleaks|OSV Scanner|Opengrep) did not report a recognizable version\. It was not run\./g,
      "$1 hat keine erkennbare Version gemeldet. Es wurde nicht ausgeführt."
    )
    .replace(
      /(Gitleaks|OSV Scanner|Opengrep) did not report its version in time\. It was not run\./g,
      "$1 hat seine Version nicht rechtzeitig gemeldet. Es wurde nicht ausgeführt."
    )
    .replace(
      /The per-engine limit of (\d+) findings was exceeded\./g,
      "Das Engine Limit von $1 Befunden wurde überschritten."
    )
    .replace(
      /The per-rule limit of (\d+) findings was exceeded: (.+?)\./g,
      "Das Regellimit von $1 Befunden wurde überschritten: $2."
    )
    .replace(
      /The per-rule limit of (\d+) findings was exceeded\./g,
      "Das Regellimit von $1 Befunden wurde überschritten."
    )
    .replace(
      /(\d+) files were omitted \((.+?)\)\./g,
      "$1 Dateien wurden ausgelassen ($2)."
    )
    .replace(/candidate files larger than 1 MB/g, "Kandidatendateien über 1 MB")
    .replace(
      /the 30 MB repository text budget was exceeded/g,
      "das Textbudget des Repository Scans von 30 MB wurde überschritten"
    )
    .replace(
      /symbolic links are outside the safe local scan scope/g,
      "symbolische Links liegen außerhalb des sicheren lokalen Scan Umfangs"
    )
    .replace(
      /candidate files containing NUL bytes/g,
      "Kandidatendateien mit NUL Bytes"
    )
    .replace(
      /candidate files without valid UTF 8 encoding/g,
      "Kandidatendateien ohne gültige UTF 8 Kodierung"
    )
    .replace(
      /(^|:\s)(completed|blocked|incomplete|not_tested|not_applicable)(?=$|[;,.])/g,
      (_match, prefix: string, state: CoverageState) =>
        `${prefix}${reportCoverageLabel(state, "de").toLowerCase()}`
    );

  return localized;
}

export function localizeReportScopeEntry(
  value: string,
  locale: Locale
): string {
  const separator = value.indexOf(": ");
  if (separator >= 0) {
    const rawCategory = value.slice(0, separator);
    const category = categoryAliases.get(rawCategory);
    if (category) {
      return `${reportCategoryLabel(category, locale)}: ${localizeCoverageReason(value.slice(separator + 2), locale)}`;
    }
  }

  const category = categoryAliases.get(value);
  return category
    ? reportCategoryLabel(category, locale)
    : localizeCoverageReason(value, locale);
}
