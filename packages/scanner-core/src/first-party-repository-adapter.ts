import { createHash } from "node:crypto";

import type {
  EngineResult,
  Locale,
  RawFinding,
  RuleMetadata
} from "@vybentis/contracts";
import { repositoryRules } from "@vybentis/rules";

import type { RepositoryScanInput, ScanFile } from "./engine.js";
import {
  selectRepositoryScanFiles,
  type SelectedRepositoryFiles
} from "./repository-scan-input.js";

type Match = Readonly<{
  file: ScanFile;
  index: number;
  rule: RuleMetadata;
  secret?: string;
}>;

function digest(value: string): `sha256:${string}` {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function lineNumber(content: string, index: number): number {
  return content.slice(0, index).split("\n").length;
}

function safeLine(content: string, index: number): string {
  const start = content.lastIndexOf("\n", index - 1) + 1;
  const end = content.indexOf("\n", index);
  return content
    .slice(start, end === -1 ? content.length : end)
    .trim()
    .replace(/\s+/g, " ")
    .slice(0, 300);
}

function rawFinding(
  match: Match,
  locale: Locale,
  observedAt: string
): RawFinding {
  const line = lineNumber(match.file.content, match.index);
  const sourceLine = safeLine(match.file.content, match.index);
  const excerpt = match.secret
    ? "[redacted]"
    : `${match.rule.id}: ${match.rule.title[locale]}`;
  return {
    ruleId: match.rule.id,
    ruleVersion: match.rule.version,
    engine: { name: "vybentis-repository", version: "1.0.0" },
    category: match.rule.category,
    severity: match.rule.severity,
    confidence: match.rule.defaultConfidence,
    title: match.rule.title[locale],
    evidence: [
      {
        kind: "repository_source",
        assetIdentity: match.file.path,
        location: `${match.file.path}:${line}`,
        stableLocation: `${match.file.path}:${line}`,
        excerpt,
        hash: digest(match.secret ?? sourceLine),
        observedAt
      }
    ],
    remediation: {
      summary: match.rule.remediation[locale],
      verification: match.rule.verification.map((step) => step[locale])
    },
    standards: match.rule.standards
  };
}

class BoundedMatchCollector {
  readonly matches: Match[] = [];
  readonly exceededRuleIds = new Set<string>();
  engineLimitExceeded = false;

  private readonly counts = new Map<string, number>();
  private readonly seen = new Set<string>();

  constructor(
    private readonly maxFindings: number,
    private readonly maxFindingsPerRule: number
  ) {}

  canScan(rule: RuleMetadata): boolean {
    return !this.engineLimitExceeded && !this.exceededRuleIds.has(rule.id);
  }

  limitReached(): boolean {
    return this.engineLimitExceeded || this.exceededRuleIds.size > 0;
  }

  add(match: Match): boolean {
    if (!this.canScan(match.rule)) return false;
    const line = lineNumber(match.file.content, match.index);
    const key = `${match.rule.id}\0${match.file.path}\0${line}`;
    if (this.seen.has(key)) return true;

    if (this.matches.length >= this.maxFindings) {
      this.engineLimitExceeded = true;
      return false;
    }
    const ruleCount = this.counts.get(match.rule.id) ?? 0;
    if (ruleCount >= this.maxFindingsPerRule) {
      this.exceededRuleIds.add(match.rule.id);
      return false;
    }

    this.seen.add(key);
    this.counts.set(match.rule.id, ruleCount + 1);
    this.matches.push(match);
    return true;
  }
}

function scanRegex(
  file: ScanFile,
  rule: RuleMetadata,
  expression: RegExp,
  collector: BoundedMatchCollector,
  secretGroup?: number,
  source = file.content
): void {
  if (!collector.canScan(rule)) return;
  const flags = expression.flags.includes("g")
    ? expression.flags
    : `${expression.flags}g`;
  const regex = new RegExp(expression.source, flags);
  let match: RegExpExecArray | null;
  while (collector.canScan(rule) && (match = regex.exec(source)) !== null) {
    const secret = secretGroup === undefined ? undefined : match[secretGroup];
    if (
      !collector.add({
        file,
        index: match.index,
        rule,
        ...(secret ? { secret } : {})
      })
    ) {
      break;
    }
    if (match[0].length === 0) regex.lastIndex += 1;
  }
}

function scanWrappedTrueLiteral(
  file: ScanFile,
  rule: RuleMetadata,
  expression: RegExp,
  collector: BoundedMatchCollector,
  source: string,
  minimumParentheses: number,
  requireSemicolon: boolean
): void {
  if (!collector.canScan(rule)) return;
  const flags = expression.flags.includes("g")
    ? expression.flags
    : `${expression.flags}g`;
  const regex = new RegExp(expression.source, flags);
  let match: RegExpExecArray | null;
  while (collector.canScan(rule) && (match = regex.exec(source)) !== null) {
    let cursor = match.index + match[0].length;
    while (/\s/.test(source[cursor] ?? "")) cursor += 1;
    let parentheses = 0;
    while (source[cursor] === "(" && parentheses < 8) {
      parentheses += 1;
      cursor += 1;
      while (/\s/.test(source[cursor] ?? "")) cursor += 1;
    }
    if (parentheses < minimumParentheses) continue;
    if (
      source.slice(cursor, cursor + 4).toLowerCase() !== "true" ||
      /[A-Za-z0-9_$]/.test(source[cursor + 4] ?? "")
    ) {
      continue;
    }
    cursor += 4;
    while (/\s/.test(source[cursor] ?? "")) cursor += 1;
    let closed = 0;
    while (closed < parentheses && source[cursor] === ")") {
      closed += 1;
      cursor += 1;
      while (/\s/.test(source[cursor] ?? "")) cursor += 1;
    }
    if (
      closed !== parentheses ||
      (requireSemicolon && source[cursor] !== ";")
    ) {
      continue;
    }
    if (!collector.add({ file, index: match.index, rule })) break;
  }
}

function scanSecrets(file: ScanFile, collector: BoundedMatchCollector): void {
  scanRegex(
    file,
    repositoryRules.privateKey,
    /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    collector,
    0
  );
  scanRegex(
    file,
    repositoryRules.stripeSecret,
    /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    collector,
    0
  );
  scanRegex(
    file,
    repositoryRules.githubToken,
    /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b/g,
    collector,
    0
  );
  scanRegex(
    file,
    repositoryRules.modelKey,
    /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
    collector,
    0
  );
  // The Firebase web API key identifies the project and belongs in the browser.
  scanRegex(
    file,
    repositoryRules.publicServerSecret,
    /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_)(?!FIREBASE_API_KEY\s*=)(?:[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|SIGNING_KEY|API_KEY))[A-Z0-9_]*\s*=\s*["']?([^\s"']{8,})/gi,
    collector,
    1
  );

  if (
    collector.canScan(repositoryRules.firebaseServiceAccount) &&
    /"type"\s*:\s*"service_account"/.test(file.content) &&
    /"private_key"\s*:\s*"-----BEGIN\s+PRIVATE\s+KEY-----/.test(file.content)
  ) {
    collector.add({
      file,
      index: file.content.search(/"type"\s*:\s*"service_account"/),
      rule: repositoryRules.firebaseServiceAccount,
      secret: file.content
    });
  }

  const jwtRule = repositoryRules.supabaseServiceRole;
  if (!collector.canScan(jwtRule)) return;
  const jwt =
    /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/g;
  let match: RegExpExecArray | null;
  while (
    collector.canScan(jwtRule) &&
    (match = jwt.exec(file.content)) !== null
  ) {
    try {
      const encodedPayload = match[0].split(".")[1];
      if (!encodedPayload) continue;
      const payload = JSON.parse(
        Buffer.from(encodedPayload, "base64url").toString("utf8")
      ) as Record<string, unknown>;
      if (
        payload.role === "service_role" &&
        !collector.add({
          file,
          index: match.index,
          rule: jwtRule,
          secret: match[0]
        })
      ) {
        break;
      }
    } catch {
      // A malformed JWT shaped value is not evidence of a service role key.
    }
  }
}

function maskSqlLiteralsAndComments(
  content: string,
  preserveQuotedIdentifiers = false
): string {
  if (!/['"$]|--|\/\*/.test(content)) return content;
  const masked = content.split("");
  const blank = (start: number, end: number): void => {
    for (let index = start; index < end; index += 1) {
      if (masked[index] !== "\n" && masked[index] !== "\r") {
        masked[index] = " ";
      }
    }
  };

  let index = 0;
  while (index < content.length) {
    if (content.startsWith("--", index)) {
      const end = content.indexOf("\n", index + 2);
      const boundary = end === -1 ? content.length : end;
      blank(index, boundary);
      index = boundary;
      continue;
    }

    if (content.startsWith("/*", index)) {
      const start = index;
      let depth = 1;
      index += 2;
      while (index < content.length && depth > 0) {
        if (content.startsWith("/*", index)) {
          depth += 1;
          index += 2;
        } else if (content.startsWith("*/", index)) {
          depth -= 1;
          index += 2;
        } else {
          index += 1;
        }
      }
      blank(start, index);
      continue;
    }

    const quote = content[index];
    if (quote === "'" || quote === '"') {
      const start = index;
      const backslashEscapes =
        quote === "'" &&
        (content[index - 1] === "e" || content[index - 1] === "E") &&
        (index < 2 || !/[A-Za-z0-9_$]/.test(content[index - 2] ?? ""));
      index += 1;
      while (index < content.length) {
        if (backslashEscapes && content[index] === "\\") {
          index = Math.min(content.length, index + 2);
          continue;
        }
        if (content[index] === quote) {
          if (content[index + 1] === quote) {
            index += 2;
            continue;
          }
          index += 1;
          break;
        }
        index += 1;
      }
      if (!(preserveQuotedIdentifiers && quote === '"')) blank(start, index);
      continue;
    }

    if (quote === "$") {
      const delimiter = content
        .slice(index)
        .match(/^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/)?.[0];
      if (delimiter) {
        const start = index;
        const close = content.indexOf(delimiter, index + delimiter.length);
        index = close === -1 ? content.length : close + delimiter.length;
        blank(start, index);
        continue;
      }
    }

    index += 1;
  }

  return masked.join("");
}

const sqlIdentifier = `(?:"(?:""|[^"])+"|[A-Za-z_][A-Za-z0-9_$]*)`;

function normalizeSqlIdentifier(value: string): string {
  return value.startsWith('"')
    ? value.slice(1, -1).replaceAll('""', '"')
    : value.toLowerCase();
}

function sqlRelation(
  statement: string,
  kind: "create" | "alter" | "drop",
  defaultSchema: string
): Readonly<{
  schema: string;
  table: string;
  key: string;
  index: number;
}> | null {
  const prefix =
    kind === "create"
      ? "\\bcreate\\s+(?:(temp|temporary|unlogged)\\s+)?table(?:\\s+if\\s+not\\s+exists)?\\s+"
      : kind === "alter"
        ? "\\balter\\s+table(?:\\s+if\\s+exists)?(?:\\s+only)?\\s+"
        : "\\bdrop\\s+table(?:\\s+if\\s+exists)?\\s+";
  const match = new RegExp(
    `${prefix}(${sqlIdentifier})(?:\\s*\\.\\s*(${sqlIdentifier}))?`,
    "i"
  ).exec(statement);
  if (
    !match ||
    (kind === "create" && /^(?:temp|temporary)$/i.test(match[1] ?? ""))
  ) {
    return null;
  }

  const firstIdentifier = match[kind === "create" ? 2 : 1];
  const secondIdentifier = match[kind === "create" ? 3 : 2];
  if (!firstIdentifier) return null;
  const schema = secondIdentifier
    ? normalizeSqlIdentifier(firstIdentifier)
    : defaultSchema;
  const table = normalizeSqlIdentifier(secondIdentifier ?? firstIdentifier);
  return { schema, table, key: `${schema}\0${table}`, index: match.index };
}

function searchPathSchemas(value: string): string[] {
  if (/\bdefault\b/i.test(value)) return ["public"];
  const schemas = [...value.matchAll(new RegExp(sqlIdentifier, "g"))]
    .map((identifier) => identifier[0])
    .filter((identifier): identifier is string => identifier !== undefined)
    .map(normalizeSqlIdentifier)
    .filter((identifier) => identifier !== "$user");
  return schemas.length > 0 ? schemas : ["public"];
}

function activeSearchPathSchema(
  schemas: readonly string[],
  absentSchemas: ReadonlySet<string>
): string {
  return (
    schemas.find((schema) => !absentSchemas.has(schema)) ??
    schemas[0] ??
    "public"
  );
}

function droppedSqlRelations(
  statement: string,
  defaultSchema: string
): readonly Readonly<{
  schema: string;
  table: string;
  key: string;
  index: number;
}>[] {
  const prefix = /\bdrop\s+table(?:\s+if\s+exists)?\s+/i.exec(statement);
  if (!prefix) return [];
  const tailStart = prefix.index + prefix[0].length;
  const tail = statement.slice(tailStart);
  const relation = new RegExp(
    `(?:^|,)\\s*(${sqlIdentifier})(?:\\s*\\.\\s*(${sqlIdentifier}))?`,
    "g"
  );
  return [...tail.matchAll(relation)].flatMap((match) => {
    const first = match[1];
    if (!first) return [];
    const second = match[2];
    const schema = second ? normalizeSqlIdentifier(first) : defaultSchema;
    const table = normalizeSqlIdentifier(second ?? first);
    return [
      {
        schema,
        table,
        key: `${schema}\0${table}`,
        index: tailStart + (match.index ?? 0)
      }
    ];
  });
}

function createdSqlSchema(statement: string): string | undefined {
  const prefix = /\bcreate\s+schema(?:\s+if\s+not\s+exists)?\s+/i.exec(
    statement
  );
  if (!prefix) return undefined;
  const tail = statement.slice(prefix.index + prefix[0].length);
  const authorization = new RegExp(
    `^\\s*authorization\\s+(${sqlIdentifier})`,
    "i"
  ).exec(tail)?.[1];
  const explicit = new RegExp(`^\\s*(${sqlIdentifier})`, "i").exec(tail)?.[1];
  const identifier = authorization ?? explicit;
  return identifier ? normalizeSqlIdentifier(identifier) : undefined;
}

function droppedSqlSchemas(statement: string): readonly string[] {
  const prefix = /\bdrop\s+schema(?:\s+if\s+exists)?\s+/i.exec(statement);
  if (!prefix) return [];
  const tail = statement.slice(prefix.index + prefix[0].length);
  const schema = new RegExp(`(?:^|,)\\s*(${sqlIdentifier})`, "g");
  return [...tail.matchAll(schema)].flatMap((match) =>
    match[1] ? [normalizeSqlIdentifier(match[1])] : []
  );
}

function scanMigrationRls(
  file: ScanFile,
  source: string,
  collector: BoundedMatchCollector
): void {
  const relations = new Map<
    string,
    Readonly<{
      schema: string;
      table: string;
      index: number;
      rlsEnabled: boolean;
    }>
  >();
  let sessionSearchPath: readonly string[] = ["public"];
  let localSearchPath: readonly string[] | null = null;
  const absentSchemas = new Set<string>();
  let transactionSnapshot: Readonly<{
    relations: ReadonlyMap<
      string,
      Readonly<{
        schema: string;
        table: string;
        index: number;
        rlsEnabled: boolean;
      }>
    >;
    sessionSearchPath: readonly string[];
    absentSchemas: ReadonlySet<string>;
  }> | null = null;
  const savepoints: {
    name: string;
    relations: ReadonlyMap<
      string,
      Readonly<{
        schema: string;
        table: string;
        index: number;
        rlsEnabled: boolean;
      }>
    >;
    sessionSearchPath: readonly string[];
    localSearchPath: readonly string[] | null;
    absentSchemas: ReadonlySet<string>;
  }[] = [];
  const newTransactionSnapshot = () =>
    ({
      relations: new Map(relations),
      sessionSearchPath: [...sessionSearchPath],
      absentSchemas: new Set(absentSchemas)
    }) as NonNullable<typeof transactionSnapshot>;
  const startTransaction = (): void => {
    transactionSnapshot = newTransactionSnapshot();
    localSearchPath = null;
    savepoints.length = 0;
  };
  const restoreRelations = (
    snapshot: ReadonlyMap<
      string,
      Readonly<{
        schema: string;
        table: string;
        index: number;
        rlsEnabled: boolean;
      }>
    >
  ): void => {
    relations.clear();
    for (const [key, value] of snapshot) relations.set(key, value);
  };
  const restoreAbsentSchemas = (snapshot: ReadonlySet<string>): void => {
    absentSchemas.clear();
    for (const schema of snapshot) absentSchemas.add(schema);
  };
  let statementStart = 0;
  while (statementStart < source.length) {
    const delimiter = source.indexOf(";", statementStart);
    const statementEnd = delimiter === -1 ? source.length : delimiter;
    const statement = source.slice(statementStart, statementEnd);
    const activeSchema = (): string =>
      activeSearchPathSchema(
        localSearchPath ?? sessionSearchPath,
        absentSchemas
      );
    if (/^\s*(?:begin|start\s+transaction)\b/i.test(statement)) {
      transactionSnapshot = newTransactionSnapshot();
      localSearchPath = null;
      savepoints.length = 0;
    }
    if (/^\s*(?:commit|end)\b/i.test(statement)) {
      transactionSnapshot = null;
      localSearchPath = null;
      savepoints.length = 0;
      if (/\band\s+chain\b/i.test(statement)) startTransaction();
    }
    const rollbackTo =
      /^\s*rollback(?:\s+(?:work|transaction))?\s+to(?:\s+savepoint)?\s+("(?:""|[^"])+"|[A-Za-z_][A-Za-z0-9_$]*)(?![A-Za-z0-9_$])/i.exec(
        statement
      );
    if (rollbackTo) {
      const name = normalizeSqlIdentifier(rollbackTo[1] ?? "");
      const savepointIndex = savepoints.findLastIndex(
        (savepoint) => savepoint.name === name
      );
      const savepoint = savepoints[savepointIndex];
      if (savepoint) {
        restoreRelations(savepoint.relations);
        sessionSearchPath = [...savepoint.sessionSearchPath];
        localSearchPath = savepoint.localSearchPath
          ? [...savepoint.localSearchPath]
          : null;
        restoreAbsentSchemas(savepoint.absentSchemas);
        savepoints.splice(savepointIndex + 1);
      }
    } else if (/^\s*(?:rollback|abort)\b/i.test(statement)) {
      if (transactionSnapshot) {
        restoreRelations(transactionSnapshot.relations);
        sessionSearchPath = [...transactionSnapshot.sessionSearchPath];
        restoreAbsentSchemas(transactionSnapshot.absentSchemas);
      }
      transactionSnapshot = null;
      localSearchPath = null;
      savepoints.length = 0;
      if (/\band\s+chain\b/i.test(statement)) startTransaction();
    }
    const savepointMatch =
      /^\s*savepoint\s+("(?:""|[^"])+"|[A-Za-z_][A-Za-z0-9_$]*)(?![A-Za-z0-9_$])/i.exec(
        statement
      );
    if (transactionSnapshot && savepointMatch) {
      savepoints.push({
        name: normalizeSqlIdentifier(savepointMatch[1] ?? ""),
        relations: new Map(relations),
        sessionSearchPath: [...sessionSearchPath],
        localSearchPath: localSearchPath ? [...localSearchPath] : null,
        absentSchemas: new Set(absentSchemas)
      });
    }
    const releaseSavepoint =
      /^\s*release(?:\s+savepoint)?\s+("(?:""|[^"])+"|[A-Za-z_][A-Za-z0-9_$]*)(?![A-Za-z0-9_$])/i.exec(
        statement
      );
    if (releaseSavepoint) {
      const name = normalizeSqlIdentifier(releaseSavepoint[1] ?? "");
      const savepointIndex = savepoints.findLastIndex(
        (savepoint) => savepoint.name === name
      );
      if (savepointIndex >= 0) savepoints.splice(savepointIndex);
    }
    if (/\breset\s+search_path\b/i.test(statement)) {
      sessionSearchPath = ["public"];
      localSearchPath = null;
    }
    const setSearchPath =
      /\bset\s+(?:(local|session)\s+)?search_path\s*(?:=|\bto\b)([\s\S]*)/i.exec(
        statement
      );
    if (setSearchPath) {
      const mode = setSearchPath[1]?.toLowerCase();
      const schemas = searchPathSchemas(setSearchPath[2] ?? "");
      if (mode === "local" && transactionSnapshot) {
        localSearchPath = schemas;
      } else if (mode !== "local") {
        sessionSearchPath = schemas;
        localSearchPath = null;
      }
    }

    const createdSchema = createdSqlSchema(statement);
    if (createdSchema) absentSchemas.delete(createdSchema);
    for (const schema of droppedSqlSchemas(statement)) {
      absentSchemas.add(schema);
      for (const [key, relation] of relations) {
        if (relation.schema === schema) relations.delete(key);
      }
    }
    const renamedSchema = new RegExp(
      `\\balter\\s+schema\\s+(${sqlIdentifier})\\s+rename\\s+to\\s+(${sqlIdentifier})`,
      "i"
    ).exec(statement);
    if (renamedSchema?.[1] && renamedSchema[2]) {
      const previousSchema = normalizeSqlIdentifier(renamedSchema[1]);
      const nextSchema = normalizeSqlIdentifier(renamedSchema[2]);
      absentSchemas.add(previousSchema);
      absentSchemas.delete(nextSchema);
      const moved: {
        previousKey: string;
        nextKey: string;
        relation: Readonly<{
          schema: string;
          table: string;
          index: number;
          rlsEnabled: boolean;
        }>;
      }[] = [];
      for (const [key, relation] of relations) {
        if (relation.schema !== previousSchema) continue;
        moved.push({
          previousKey: key,
          nextKey: `${nextSchema}\0${relation.table}`,
          relation: { ...relation, schema: nextSchema }
        });
      }
      for (const move of moved) {
        relations.delete(move.previousKey);
        relations.set(move.nextKey, move.relation);
      }
    }

    const createdRelation = sqlRelation(statement, "create", activeSchema());
    if (createdRelation) {
      relations.set(createdRelation.key, {
        schema: createdRelation.schema,
        table: createdRelation.table,
        index: statementStart + createdRelation.index,
        rlsEnabled: false
      });
    }
    if (/\b(?:enable|disable)\s+row\s+level\s+security\b/i.test(statement)) {
      const alteredRelation = sqlRelation(statement, "alter", activeSchema());
      const current = alteredRelation
        ? relations.get(alteredRelation.key)
        : undefined;
      if (alteredRelation && current) {
        relations.set(alteredRelation.key, {
          ...current,
          rlsEnabled: /\benable\s+row\s+level\s+security\b/i.test(statement)
        });
      }
    }
    const renamedRelation = sqlRelation(statement, "alter", activeSchema());
    const renameTarget = new RegExp(
      `\\brename\\s+to\\s+(${sqlIdentifier})`,
      "i"
    ).exec(statement)?.[1];
    if (renamedRelation && renameTarget) {
      const current = relations.get(renamedRelation.key);
      if (current) {
        relations.delete(renamedRelation.key);
        const table = normalizeSqlIdentifier(renameTarget);
        relations.set(`${current.schema}\0${table}`, { ...current, table });
      }
    }
    const movedRelation = sqlRelation(statement, "alter", activeSchema());
    const movedSchema = new RegExp(
      `\\bset\\s+schema\\s+(${sqlIdentifier})`,
      "i"
    ).exec(statement)?.[1];
    if (movedRelation && movedSchema) {
      const schema = normalizeSqlIdentifier(movedSchema);
      const current = relations.get(movedRelation.key) ?? {
        schema: movedRelation.schema,
        table: movedRelation.table,
        index: statementStart + movedRelation.index,
        rlsEnabled: false
      };
      relations.delete(movedRelation.key);
      relations.set(`${schema}\0${current.table}`, { ...current, schema });
    }
    for (const droppedRelation of droppedSqlRelations(
      statement,
      activeSchema()
    )) {
      relations.delete(droppedRelation.key);
    }

    if (delimiter === -1) break;
    statementStart = delimiter + 1;
  }

  for (const relation of relations.values()) {
    if (relation.schema !== "public" || relation.rlsEnabled) continue;
    if (
      !collector.add({
        file,
        index: relation.index,
        rule: repositoryRules.migrationRls
      })
    ) {
      break;
    }
  }
}

function scanDefinerSearchPaths(
  file: ScanFile,
  masked: string,
  collector: BoundedMatchCollector
): void {
  let statementStart = 0;
  while (statementStart < masked.length) {
    const delimiter = masked.indexOf(";", statementStart);
    const statementEnd = delimiter === -1 ? masked.length : delimiter;
    const statement = masked.slice(statementStart, statementEnd);
    if (
      /\b(?:create\s+(?:or\s+replace\s+)?|alter\s+)(?:function|procedure)\b/i.test(
        statement
      ) &&
      !/\bset\s+search_path\s*(?:=|\bto\b)/i.test(statement)
    ) {
      const securityDefiner = /\bsecurity\s+definer\b/gi;
      let match: RegExpExecArray | null;
      while (
        collector.canScan(repositoryRules.definerSearchPath) &&
        (match = securityDefiner.exec(statement)) !== null
      ) {
        if (
          !collector.add({
            file,
            index: statementStart + match.index,
            rule: repositoryRules.definerSearchPath
          })
        ) {
          break;
        }
      }
    }
    if (delimiter === -1) break;
    statementStart = delimiter + 1;
  }
}

function scanSql(file: ScanFile, collector: BoundedMatchCollector): void {
  if (!file.path.toLowerCase().endsWith(".sql")) return;
  const masked = maskSqlLiteralsAndComments(file.content);
  scanWrappedTrueLiteral(
    file,
    repositoryRules.unrestrictedUsing,
    /\busing\b/gi,
    collector,
    masked,
    1,
    false
  );
  if (collector.limitReached()) return;
  scanWrappedTrueLiteral(
    file,
    repositoryRules.unrestrictedCheck,
    /\bwith\s+check\b/gi,
    collector,
    masked,
    1,
    false
  );
  if (collector.limitReached()) return;
  scanDefinerSearchPaths(file, masked, collector);
  if (collector.limitReached()) return;
  if (!/\b(?:supabase\/migrations|migrations)\//i.test(file.path)) return;
  scanMigrationRls(
    file,
    maskSqlLiteralsAndComments(file.content, true),
    collector
  );
}

type SourceRange = Readonly<{
  start: number;
  end: number;
  headerStart: number;
  name?: string;
  exported: boolean;
  parameterBindings: readonly (readonly string[])[];
  requestNames: readonly string[];
  requestDataNames: readonly string[];
  stripeEventDataNames: readonly string[];
  requestBodyHasEventType: boolean;
}>;

type FunctionHeader = Readonly<{
  parameters: string;
  parameterStart: number;
  headerStart: number;
  name?: string;
  exported: boolean;
}>;

function decoratedBodyParameters(parameters: string): readonly Readonly<{
  name: string;
  stripeEvent: boolean;
  eventType: boolean;
}>[] {
  const results: { name: string; stripeEvent: boolean; eventType: boolean }[] =
    [];
  const decorator = /@Body\b/g;
  while (decorator.exec(parameters) !== null) {
    let cursor = decorator.lastIndex;
    while (/\s/.test(parameters[cursor] ?? "")) cursor += 1;
    if (parameters[cursor] !== "(") continue;
    let depth = 0;
    let closed = false;
    const limit = Math.min(parameters.length, cursor + 1000);
    for (; cursor < limit; cursor += 1) {
      if (parameters[cursor] === "(") depth += 1;
      else if (parameters[cursor] === ")") {
        depth -= 1;
        if (depth === 0) {
          cursor += 1;
          closed = true;
          break;
        }
      }
      if (depth > 8) break;
    }
    if (!closed) continue;
    while (/\s/.test(parameters[cursor] ?? "")) cursor += 1;
    const names: string[] = [];
    let eventType = false;
    const identifier = /^[A-Za-z_$][\w$]*/.exec(parameters.slice(cursor))?.[0];
    if (identifier) {
      names.push(identifier);
      cursor += identifier.length;
    } else if (parameters[cursor] === "{") {
      const bindingStart = cursor + 1;
      let bindingDepth = 0;
      let bindingEnd = -1;
      const bindingLimit = Math.min(parameters.length, cursor + 1000);
      for (; cursor < bindingLimit; cursor += 1) {
        if (parameters[cursor] === "{") bindingDepth += 1;
        else if (parameters[cursor] === "}") {
          bindingDepth -= 1;
          if (bindingDepth === 0) {
            bindingEnd = cursor;
            cursor += 1;
            break;
          }
        }
        if (bindingDepth > 8) break;
      }
      if (bindingEnd === -1) continue;
      const bindings = parameters.slice(bindingStart, bindingEnd);
      eventType = bindings
        .split(",")
        .some((binding) =>
          /^(?:["']type["']|type)\s*(?::|=|$)/i.test(
            binding.trim().replace(/^\.\.\./, "")
          )
        );
      names.push(
        ...bindings
          .split(",")
          .map((binding) => binding.trim().replace(/^\.\.\./, ""))
          .map((binding) => binding.split("=")[0]?.trim() ?? "")
          .map((binding) => binding.split(":").at(-1)?.trim() ?? "")
          .filter((binding) => /^[A-Za-z_$][\w$]*$/.test(binding))
      );
    }
    if (names.length === 0) continue;
    const nextParameter = parameters.indexOf(",", cursor);
    const annotation = parameters.slice(
      cursor,
      nextParameter === -1 ? parameters.length : nextParameter
    );
    for (const name of names) {
      results.push({
        name,
        stripeEvent: /:\s*Stripe\s*\.\s*Event\b/i.test(annotation),
        eventType
      });
    }
    decorator.lastIndex = cursor;
  }
  return results;
}

function maskCodeLiteralsAndComments(
  content: string,
  preservePropertyKeys = false
): string {
  const masked = content.split("");
  const blank = (start: number, end: number): void => {
    for (let index = start; index < end; index += 1) {
      if (masked[index] !== "\n" && masked[index] !== "\r") {
        masked[index] = " ";
      }
    }
  };

  let index = 0;
  let previousSignificant = "";
  while (index < content.length) {
    if (content.startsWith("//", index)) {
      const end = content.indexOf("\n", index + 2);
      const boundary = end === -1 ? content.length : end;
      blank(index, boundary);
      index = boundary;
      continue;
    }
    if (content.startsWith("/*", index)) {
      const start = index;
      const end = content.indexOf("*/", index + 2);
      index = end === -1 ? content.length : end + 2;
      blank(start, index);
      continue;
    }

    const quote = content[index];
    if (quote === "'" || quote === '"' || quote === "`") {
      const start = index;
      index += 1;
      while (index < content.length) {
        if (content[index] === "\\") {
          index = Math.min(content.length, index + 2);
          continue;
        }
        if (content[index] === quote) {
          index += 1;
          break;
        }
        index += 1;
      }
      let next = index;
      while (/\s/.test(content[next] ?? "")) next += 1;
      const propertyAccessKey =
        preservePropertyKeys &&
        quote !== "`" &&
        previousSignificant === "[" &&
        content[next] === "]";
      if (
        (!preservePropertyKeys || quote === "`" || content[next] !== ":") &&
        !propertyAccessKey
      ) {
        blank(start, index);
      }
      previousSignificant = "value";
      continue;
    }

    if (quote === "/") {
      const canStartRegex =
        previousSignificant === "" ||
        /[([{,:;=!?&|+*%^~<>-]/.test(previousSignificant);
      if (canStartRegex) {
        const start = index;
        let inCharacterClass = false;
        index += 1;
        while (index < content.length) {
          if (content[index] === "\\") {
            index = Math.min(content.length, index + 2);
            continue;
          }
          if (content[index] === "[") inCharacterClass = true;
          if (content[index] === "]") inCharacterClass = false;
          if (content[index] === "/" && !inCharacterClass) {
            index += 1;
            while (/[A-Za-z]/.test(content[index] ?? "")) index += 1;
            break;
          }
          if (content[index] === "\n" || content[index] === "\r") break;
          index += 1;
        }
        blank(start, index);
        previousSignificant = "value";
        continue;
      }
    }

    if (!/\s/.test(quote ?? "")) previousSignificant = quote ?? "";
    index += 1;
  }
  return masked.join("");
}

function matchingOpenParenthesis(source: string, close: number): number {
  let depth = 0;
  const limit = Math.max(0, close - 2000);
  for (let cursor = close; cursor >= limit; cursor -= 1) {
    if (source[cursor] === ")") depth += 1;
    else if (source[cursor] === "(") {
      depth -= 1;
      if (depth === 0) return cursor;
    }
    if (depth > 16) return -1;
  }
  return -1;
}

function matchingOpenAngleBracket(source: string, close: number): number {
  let depth = 0;
  const limit = Math.max(0, close - 2000);
  for (let cursor = close; cursor >= limit; cursor -= 1) {
    if (source[cursor] === ">") depth += 1;
    else if (source[cursor] === "<") {
      depth -= 1;
      if (depth === 0) return cursor;
    }
    if (depth > 16) return -1;
  }
  return -1;
}

function functionHeaderStart(source: string, parameterStart: number): number {
  const limit = Math.max(0, parameterStart - 2000);
  for (let cursor = parameterStart - 1; cursor >= limit; cursor -= 1) {
    if (source[cursor] === ";" || source[cursor] === "{") return cursor + 1;
    if (source[cursor] === "}") return cursor + 1;
  }
  return limit;
}

function stripTrailingGeneric(source: string): string {
  const trimmed = source.trimEnd();
  if (!trimmed.endsWith(">")) return trimmed;
  const open = matchingOpenAngleBracket(trimmed, trimmed.length - 1);
  return open < 0 ? trimmed : trimmed.slice(0, open).trimEnd();
}

function arrowParameterClose(source: string, arrowStart: number): number {
  let cursor = arrowStart - 1;
  while (/\s/.test(source[cursor] ?? "")) cursor -= 1;
  const limit = Math.max(0, cursor - 2000);
  for (; cursor >= limit; cursor -= 1) {
    if (source[cursor] !== ")") continue;
    const open = matchingOpenParenthesis(source, cursor);
    if (open < 0) continue;
    let prefix = open - 1;
    while (/\s/.test(source[prefix] ?? "")) prefix -= 1;
    const returnType = source.slice(cursor + 1, arrowStart).trim();
    if (returnType.startsWith(":")) return cursor;
    if (returnType === "" && source[prefix] !== ":") return cursor;
  }
  return -1;
}

function functionParametersBeforeBody(
  source: string,
  bodyStart: number
): FunctionHeader | null {
  let cursor = bodyStart - 1;
  while (/\s/.test(source[cursor] ?? "")) cursor -= 1;

  if (source[cursor] === ">" && source[cursor - 1] === "=") {
    const arrowStart = cursor - 1;
    const close = arrowParameterClose(source, arrowStart);
    if (close >= 0) {
      const open = matchingOpenParenthesis(source, close);
      if (open < 0) return null;
      const prefix = source.slice(Math.max(0, open - 1000), open);
      const assignedName =
        /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[\s\S]{0,500})?=\s*(?:async\s*)?(?:<[^<>]{1,500}>\s*)?$/.exec(
          prefix
        )?.[1];
      return {
        parameters: source.slice(open + 1, close),
        parameterStart: open,
        headerStart: functionHeaderStart(source, open),
        ...(assignedName ? { name: assignedName } : {}),
        exported: /\bexport\b/.test(prefix)
      };
    }

    cursor = arrowStart - 1;
    while (/\s/.test(source[cursor] ?? "")) cursor -= 1;
    const end = cursor + 1;
    while (/[\w$]/.test(source[cursor] ?? "")) cursor -= 1;
    const parameter = source.slice(cursor + 1, end);
    if (!/^[A-Za-z_$][\w$]*$/.test(parameter)) return null;
    return {
      parameters: parameter,
      parameterStart: cursor + 1,
      headerStart: functionHeaderStart(source, cursor + 1),
      exported: /\bexport\b/.test(
        source.slice(Math.max(0, cursor - 1000), cursor + 1)
      )
    };
  }

  let close = source[cursor] === ")" ? cursor : -1;
  if (close < 0) {
    const limit = Math.max(0, bodyStart - 2000);
    for (
      let candidate = source.lastIndexOf(")", cursor);
      candidate >= limit;
      candidate = source.lastIndexOf(")", candidate - 1)
    ) {
      const returnType = source.slice(candidate + 1, bodyStart).trim();
      if (returnType.startsWith(":") && returnType !== ":") {
        close = candidate;
        break;
      }
    }
  }
  if (close < 0) return null;
  const open = matchingOpenParenthesis(source, close);
  if (open < 0) return null;
  const prefix = source.slice(Math.max(0, open - 1000), open).trimEnd();
  const withoutGeneric = stripTrailingGeneric(prefix);
  const declaredFunction =
    /\bfunction\s*(?:\*\s*)?(?:[A-Za-z_$][\w$]*)?\s*$/.test(withoutGeneric);
  const declaredName = /\bfunction\s*(?:\*\s*)?([A-Za-z_$][\w$]*)\s*$/.exec(
    withoutGeneric
  )?.[1];
  const methodName = /([A-Za-z_$][\w$]*)\s*$/.exec(withoutGeneric)?.[1];
  const methodPrefix = methodName
    ? withoutGeneric
        .slice(0, withoutGeneric.length - methodName.length)
        .trimEnd()
    : "";
  const methodBody =
    methodName !== undefined &&
    !new Set([
      "if",
      "for",
      "while",
      "switch",
      "catch",
      "with",
      "return",
      "new"
    ]).has(methodName) &&
    !/[.@]$/.test(methodPrefix);
  if (!declaredFunction && !methodBody) return null;
  const name = declaredName ?? methodName;
  return {
    parameters: source.slice(open + 1, close),
    parameterStart: open,
    headerStart: functionHeaderStart(source, open),
    ...(name ? { name } : {}),
    exported: /\bexport\b/.test(prefix)
  };
}

function splitTopLevelValues(value: string): string[] {
  const values: string[] = [];
  let start = 0;
  let parentheses = 0;
  let brackets = 0;
  let braces = 0;
  let angles = 0;
  for (let index = 0; index < value.length; index += 1) {
    const character = value[index];
    if (character === "(") parentheses += 1;
    else if (character === ")") parentheses = Math.max(0, parentheses - 1);
    else if (character === "[") brackets += 1;
    else if (character === "]") brackets = Math.max(0, brackets - 1);
    else if (character === "{") braces += 1;
    else if (character === "}") braces = Math.max(0, braces - 1);
    else if (character === "<") angles += 1;
    else if (character === ">") angles = Math.max(0, angles - 1);
    else if (
      character === "," &&
      parentheses === 0 &&
      brackets === 0 &&
      braces === 0 &&
      angles === 0
    ) {
      values.push(value.slice(start, index));
      start = index + 1;
    }
  }
  values.push(value.slice(start));
  return values;
}

function stripParameterDecorators(parameter: string): string {
  let result = parameter.trim();
  while (result.startsWith("@")) {
    const decorator = /^@[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*/.exec(
      result
    );
    if (!decorator) break;
    let cursor = decorator[0].length;
    while (/\s/.test(result[cursor] ?? "")) cursor += 1;
    if (result[cursor] === "(") {
      let depth = 0;
      const limit = Math.min(result.length, cursor + 1000);
      for (; cursor < limit; cursor += 1) {
        if (result[cursor] === "(") depth += 1;
        else if (result[cursor] === ")") {
          depth -= 1;
          if (depth === 0) {
            cursor += 1;
            break;
          }
        }
      }
    }
    result = result.slice(cursor).trimStart();
  }
  return result;
}

function parameterBindings(parameters: string): readonly (readonly string[])[] {
  return splitTopLevelValues(parameters).map((rawParameter) => {
    const parameter = stripParameterDecorators(rawParameter)
      .replace(/^\.\.\./, "")
      .trim();
    if (parameter.startsWith("{")) {
      const end = parameter.indexOf("}");
      return end < 0 ? [] : destructuredBindingNames(parameter.slice(1, end));
    }
    if (parameter.startsWith("[")) return [];
    const name = /^([A-Za-z_$][\w$]*)/.exec(parameter)?.[1];
    return name ? [name] : [];
  });
}

function functionBodyRanges(source: string): SourceRange[] {
  const stack: {
    start: number;
    functionBody: boolean;
    headerStart: number;
    name?: string;
    exported: boolean;
    parameterBindings: readonly (readonly string[])[];
    requestNames: readonly string[];
    requestDataNames: readonly string[];
    stripeEventDataNames: readonly string[];
    requestBodyHasEventType: boolean;
  }[] = [];
  const ranges: SourceRange[] = [];
  for (let index = 0; index < source.length; index += 1) {
    if (source[index] === "{") {
      const header = functionParametersBeforeBody(source, index);
      const parameters = header?.parameters ?? null;
      const functionBody = header !== null;
      const requestNames: string[] = [];
      const requestDataNames: string[] = [];
      const stripeEventDataNames: string[] = [];
      let requestBodyHasEventType = false;
      if (parameters !== null) {
        for (const bodyParameter of decoratedBodyParameters(parameters)) {
          requestDataNames.push(bodyParameter.name);
          requestBodyHasEventType ||= bodyParameter.eventType;
          if (bodyParameter.stripeEvent) {
            stripeEventDataNames.push(bodyParameter.name);
          }
        }
        const parameter =
          /(?:^|,)\s*([A-Za-z_$][\w$]*)\s*\??\s*(?::\s*([^,=]+))?/g;
        let match: RegExpExecArray | null;
        while ((match = parameter.exec(parameters)) !== null) {
          const name = match[1];
          const annotation = match[2] ?? "";
          if (
            name &&
            (/\b(?:Request|FormData|[A-Za-z_$][\w$.]*(?:Request|FormData))\b/.test(
              annotation
            ) ||
              /(?:^req|request$|formdata$)/i.test(name))
          ) {
            requestNames.push(name);
          }
        }
      }
      stack.push({
        start: index,
        functionBody,
        headerStart: header?.headerStart ?? index,
        ...(header?.name ? { name: header.name } : {}),
        exported: header?.exported ?? false,
        parameterBindings:
          parameters === null ? [] : parameterBindings(parameters),
        requestNames,
        requestDataNames,
        stripeEventDataNames,
        requestBodyHasEventType
      });
      continue;
    }
    if (source[index] !== "}") continue;
    const open = stack.pop();
    if (open?.functionBody) {
      ranges.push({
        start: open.start,
        end: index + 1,
        headerStart: open.headerStart,
        ...(open.name ? { name: open.name } : {}),
        exported: open.exported,
        parameterBindings: open.parameterBindings,
        requestNames: open.requestNames,
        requestDataNames: open.requestDataNames,
        stripeEventDataNames: open.stripeEventDataNames,
        requestBodyHasEventType: open.requestBodyHasEventType
      });
    }
  }
  return ranges;
}

function scopeForMatch(
  source: string,
  matchIndex: number,
  ranges: readonly SourceRange[]
): Readonly<{ key: string; content: string }> {
  const containing = ranges
    .filter(({ start, end }) => start < matchIndex && matchIndex < end)
    .sort((left, right) => right.start - left.start)[0];
  if (!containing) {
    const start = source.lastIndexOf(";", matchIndex - 1) + 1;
    const delimiter = source.indexOf(";", matchIndex);
    const end = delimiter === -1 ? source.length : delimiter + 1;
    return {
      key: `statement:${start}:${end}`,
      content: source.slice(start, end)
    };
  }

  const scoped = source.slice(containing.start, containing.end).split("");
  for (const nested of ranges) {
    if (
      nested.start <= containing.start ||
      nested.end >= containing.end ||
      (nested.start <= matchIndex && matchIndex < nested.end)
    ) {
      continue;
    }
    for (
      let index = nested.start - containing.start;
      index < nested.end - containing.start;
      index += 1
    ) {
      if (scoped[index] !== "\n" && scoped[index] !== "\r") {
        scoped[index] = " ";
      }
    }
  }
  return {
    key: `function:${containing.start}:${containing.end}`,
    content: scoped.join("")
  };
}

function requestAliasesByScope(
  source: string,
  ranges: readonly SourceRange[]
): Map<string, Set<string>> {
  const aliases = new Map(
    ranges.map((range) => [
      `function:${range.start}:${range.end}`,
      new Set(range.requestNames)
    ])
  );
  const scopeAliases = (index: number) => {
    const scope = scopeForMatch(source, index, ranges);
    const existing = aliases.get(scope.key);
    if (existing) return { scope, names: existing };
    const names = new Set<string>();
    aliases.set(scope.key, names);
    return { scope, names };
  };
  const assignment = new RegExp(
    `\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*(?::[^=;\\n]+)?=\\s*(?:([A-Za-z_$][\\w$]*\\s*\\.\\s*req)|([A-Za-z_$][\\w$]*))(?:\\s*\\.\\s*clone\\s*\\(\\s*\\))?`,
    "gi"
  );
  let changed = true;
  while (changed) {
    changed = false;
    assignment.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = assignment.exec(source)) !== null) {
      const alias = match[1];
      const origin = match[3];
      if (!alias) continue;
      const { names } = scopeAliases(match.index);
      if (!match[2] && (!origin || !names.has(origin))) continue;
      if (!names.has(alias)) {
        names.add(alias);
        changed = true;
      }
    }
  }
  return aliases;
}

function destructuredBindingNames(bindings: string): string[] {
  return bindings
    .split(",")
    .map((binding) => binding.trim().replace(/^\.\.\./, ""))
    .map((binding) => binding.split("=")[0]?.trim() ?? "")
    .map((binding) => binding.split(":").at(-1)?.trim() ?? "")
    .filter((binding) => /^[A-Za-z_$][\w$]*$/.test(binding));
}

function expressionUsesName(expression: string, name: string): boolean {
  return new RegExp(`(?:^|[^\\w$])${name}(?:[^\\w$]|$)`).test(expression);
}

function expressionUsesAnyName(
  expression: string,
  names: ReadonlySet<string>
): boolean {
  return [...names].some((name) => expressionUsesName(expression, name));
}

function trustedPriceResolver(expression: string): boolean {
  return (
    /^\s*(?:await\s+)?(?:this\s*\.\s*)?(?:db|database|prisma|catalog|priceCatalog|productCatalog|repository|repo)\b(?:\s*\.\s*[A-Za-z_$][\w$]*){0,8}\s*\.\s*(?:find(?:Unique|First|Many)?|get|lookup|resolve|select|query|fetch)\s*\([\s\S]{0,3000}\)\s*$/i.test(
      expression
    ) ||
    /^\s*(?:await\s+)?(?:get|lookup|resolve|load|fetch)(?:Trusted|Server|Catalog|Product|Plan)+(?:Price|Pricing|Product|Plan)\s*\([\s\S]{0,3000}\)\s*$/i.test(
      expression
    )
  );
}

function declarationAssignments(source: string): readonly Readonly<{
  index: number;
  names: readonly string[];
  rawBodyBindingNames: readonly string[];
  destructured: boolean;
  expression: string;
}>[] {
  const assignments: {
    index: number;
    names: readonly string[];
    rawBodyBindingNames: readonly string[];
    destructured: boolean;
    expression: string;
  }[] = [];
  const declaration =
    /\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)\s*(?::[^=;]{1,1000})?|\{([^{}]{1,1000})\})\s*=\s*/gi;
  let match: RegExpExecArray | null;
  while ((match = declaration.exec(source)) !== null) {
    const expressionStart = declaration.lastIndex;
    const expression = propertyValueExpression(source, expressionStart, true);
    if (expression.length === 0 || expression.length > 4000) continue;
    assignments.push({
      index: match.index,
      names: match[1] ? [match[1]] : destructuredBindingNames(match[2] ?? ""),
      rawBodyBindingNames: match[1]
        ? []
        : (match[2] ?? "").split(",").flatMap((binding) => {
            const rawBody =
              /^(?:body|rawBody)\s*(?::\s*([A-Za-z_$][\w$]*))?/i.exec(
                binding.trim()
              );
            return rawBody ? [rawBody[1] ?? rawBody[0].trim()] : [];
          }),
      destructured: match[2] !== undefined,
      expression
    });
  }
  return assignments;
}

function topLevelVariableDeclarations(
  source: string,
  ranges: readonly SourceRange[]
): readonly Readonly<{ index: number; names: readonly string[] }>[] {
  const declarations = declarationAssignments(source)
    .filter(
      (assignment) => rangeForMatch(ranges, assignment.index) === undefined
    )
    .map(({ index, names }) => ({ index, names }));
  const simpleDeclaration = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\b/gi;
  let match: RegExpExecArray | null;
  while ((match = simpleDeclaration.exec(source)) !== null) {
    if (match[1] && rangeForMatch(ranges, match.index) === undefined) {
      declarations.push({ index: match.index, names: [match[1]] });
    }
  }
  return declarations.sort((left, right) => left.index - right.index);
}

function requestDataNamesByScope(
  source: string,
  ranges: readonly SourceRange[],
  requestAliases: ReadonlyMap<string, ReadonlySet<string>>
): Map<string, Set<string>> {
  const dataNames = new Map(
    ranges.map((range) => {
      const key = `function:${range.start}:${range.end}`;
      const names = new Set([
        ...range.requestNames,
        ...range.requestDataNames,
        ...(requestAliases.get(key) ?? [])
      ]);
      if (
        range.exported &&
        /(?:checkout|payment|charge|purchase|order|session)/i.test(
          range.name ?? ""
        )
      ) {
        for (const binding of range.parameterBindings.flat()) {
          if (/^(?:body|data|input|payload|dto)$/i.test(binding)) {
            names.add(binding);
          }
        }
      }
      return [key, names] as const;
    })
  );
  const namesFor = (index: number) => {
    const scope = scopeForMatch(source, index, ranges);
    const existing = dataNames.get(scope.key);
    if (existing) return { scope, names: existing };
    const names = new Set<string>();
    dataNames.set(scope.key, names);
    return { scope, names };
  };
  const requestJson = new RegExp(
    `\\b(?:const|let|var)\\s+(?:([A-Za-z_$][\\w$]*)\\s*(?::[^=;\\n]+)?|\\{([^{}]{1,1000})\\})\\s*=\\s*(?:await\\s+)?(?:([A-Za-z_$][\\w$]*\\s*\\.\\s*req)|([A-Za-z_$][\\w$]*))(?:\\s*\\.\\s*clone\\s*\\(\\s*\\))?\\s*\\.\\s*(?:json(?:\\s*<[^<>\\n]{1,500}>)?|formData|valid)\\s*\\(`,
    "gi"
  );
  let match: RegExpExecArray | null;
  while ((match = requestJson.exec(source)) !== null) {
    const { scope, names } = namesFor(match.index);
    const aliases = requestAliases.get(scope.key) ?? new Set<string>();
    const directContext = match[3] !== undefined;
    const origin = match[4];
    if (!directContext && (!origin || !aliases.has(origin))) continue;
    if (match[1]) names.add(match[1]);
    for (const name of destructuredBindingNames(match[2] ?? "")) {
      names.add(name);
    }
  }

  const assignments = declarationAssignments(source);
  let changed = true;
  while (changed) {
    changed = false;
    for (const assignment of assignments) {
      const { names } = namesFor(assignment.index);
      if (
        trustedPriceResolver(assignment.expression) ||
        !expressionUsesAnyName(assignment.expression, names)
      ) {
        continue;
      }
      for (const name of assignment.names) {
        if (!names.has(name)) {
          names.add(name);
          changed = true;
        }
      }
    }
  }
  return dataNames;
}

function propertyValueExpression(
  source: string,
  start: number,
  stopAtSemicolon = false
): string {
  let cursor = start;
  while (/\s/.test(source[cursor] ?? "")) cursor += 1;
  const expressionStart = cursor;
  let parentheses = 0;
  let brackets = 0;
  let braces = 0;
  const limit = Math.min(source.length, expressionStart + 4000);
  while (cursor < limit) {
    const character = source[cursor];
    if (character === "(") parentheses += 1;
    else if (character === ")") {
      if (parentheses === 0) break;
      parentheses -= 1;
    } else if (character === "[") brackets += 1;
    else if (character === "]") {
      if (brackets === 0) break;
      brackets -= 1;
    } else if (character === "{") braces += 1;
    else if (character === "}") {
      if (braces === 0) break;
      braces -= 1;
    } else if (
      (character === "," || (stopAtSemicolon && character === ";")) &&
      parentheses === 0 &&
      brackets === 0 &&
      braces === 0
    ) {
      break;
    }
    cursor += 1;
  }
  return source.slice(expressionStart, cursor);
}

function objectPropertyAncestors(
  source: string,
  index: number
): readonly string[] {
  const stack: { close: "}" | "]"; property?: string }[] = [];
  const limit = Math.min(source.length, index);
  for (let cursor = 0; cursor < limit; cursor += 1) {
    const character = source[cursor];
    if (character === "{" || character === "[") {
      const prefix = source.slice(Math.max(0, cursor - 300), cursor);
      const property = /(?:\b([A-Za-z_$][\w$]*)|["']([^"']+)["'])\s*:\s*$/.exec(
        prefix
      );
      const propertyName = (property?.[1] ?? property?.[2])?.toLowerCase();
      stack.push({
        close: character === "{" ? "}" : "]",
        ...(propertyName ? { property: propertyName } : {})
      });
      continue;
    }
    if (character !== "}" && character !== "]") continue;
    const matching = stack.findLastIndex(({ close }) => close === character);
    if (matching >= 0) stack.splice(matching);
  }
  return stack.flatMap(({ property }) => (property ? [property] : []));
}

function matchingCloseParenthesis(source: string, open: number): number {
  let depth = 0;
  const limit = Math.min(source.length, open + 20_000);
  for (let cursor = open; cursor < limit; cursor += 1) {
    if (source[cursor] === "(") depth += 1;
    else if (source[cursor] === ")") {
      depth -= 1;
      if (depth === 0) return cursor;
    }
    if (depth > 32) return -1;
  }
  return -1;
}

function matchingCloseBrace(source: string, open: number): number {
  let depth = 0;
  const limit = Math.min(source.length, open + 20_000);
  for (let cursor = open; cursor < limit; cursor += 1) {
    if (source[cursor] === "{") depth += 1;
    else if (source[cursor] === "}") {
      depth -= 1;
      if (depth === 0) return cursor;
    }
    if (depth > 64) return -1;
  }
  return -1;
}

function enclosingClass(
  source: string,
  index: number
): Readonly<{ name: string; open: number }> | undefined {
  const limit = Math.max(0, index - 20_000);
  let depth = 0;
  for (let cursor = index - 1; cursor >= limit; cursor -= 1) {
    if (source[cursor] === "}") depth += 1;
    else if (source[cursor] === "{") {
      if (depth > 0) {
        depth -= 1;
        continue;
      }
      const header = source.slice(Math.max(limit, cursor - 1000), cursor);
      const name = /\bclass\s+([A-Za-z_$][\w$]*)[^{}]*$/.exec(header)?.[1];
      if (name) return { name, open: cursor };
    }
    if (depth > 64) return undefined;
  }
  return undefined;
}

function enclosingClassName(source: string, index: number): string | undefined {
  return enclosingClass(source, index)?.name;
}

function enclosingControllerPath(
  original: string,
  masked: string,
  index: number
): string | undefined {
  const enclosing = enclosingClass(masked, index);
  if (!enclosing) return undefined;
  const start = Math.max(0, enclosing.open - 4000);
  const header = masked.slice(start, enclosing.open);
  const controller = /@Controller\s*\(/gi;
  let last: RegExpExecArray | null = null;
  let match: RegExpExecArray | null;
  while ((match = controller.exec(header)) !== null) last = match;
  if (!last) return undefined;
  const open = start + last.index + last[0].lastIndexOf("(");
  return /^\s*(["'])([^"'\r\n]{0,500})\1/.exec(
    original.slice(open + 1, Math.min(enclosing.open, open + 1000))
  )?.[2];
}

function rangeForMatch(
  ranges: readonly SourceRange[],
  index: number
): SourceRange | undefined {
  return ranges
    .filter(({ start, end }) => start < index && index < end)
    .sort((left, right) => right.start - left.start)[0];
}

function routePaths(
  original: string,
  masked: string,
  start = 0,
  end = masked.length
): string[] {
  const paths: string[] = [];
  const route = /(?:@(?:Post|All|Use|Route)|\.[ \t]*(?:post|all|use))\s*\(/gi;
  route.lastIndex = start;
  let match: RegExpExecArray | null;
  while ((match = route.exec(masked)) !== null && match.index < end) {
    const open = match.index + match[0].lastIndexOf("(");
    const argumentTail = original.slice(open + 1, Math.min(end, open + 1000));
    const literal = /^\s*(["'])([^"'\r\n]{0,500})\1/.exec(argumentTail)?.[2];
    if (literal !== undefined) paths.push(literal);
  }
  return paths;
}

function stripeWebhookRoute(path: string): boolean {
  const normalized = path.toLowerCase();
  return (
    /(?:stripe[^/]*[-_.]?webhook|webhook[^/]*[-_.]?stripe|stripe[-_.]?hook)/.test(
      normalized
    ) ||
    (normalized.includes("stripe") &&
      /(?:^|[/_-])hooks?(?:[/_-]|$)/.test(normalized))
  );
}

function namedStripeWebhookHandlers(
  original: string,
  masked: string
): ReadonlySet<string> {
  const handlers = new Set<string>();
  const route = /\.[ \t]*(?:post|all|use)\s*\(/gi;
  let match: RegExpExecArray | null;
  while ((match = route.exec(masked)) !== null) {
    const open = match.index + match[0].lastIndexOf("(");
    const close = matchingCloseParenthesis(masked, open);
    if (close < 0) continue;
    const rawArguments = original.slice(open + 1, close);
    const path = /^\s*(["'])([^"'\r\n]{0,500})\1/.exec(rawArguments)?.[2];
    if (!path || !stripeWebhookRoute(path)) continue;
    const arguments_ = splitTopLevelValues(masked.slice(open + 1, close));
    const handler = arguments_.at(-1)?.trim();
    const name = /^(?:[A-Za-z_$][\w$]*\s*\.\s*)*([A-Za-z_$][\w$]*)$/.exec(
      handler ?? ""
    )?.[1];
    if (name) handlers.add(name);
  }
  return handlers;
}

function canonicalRequestNames(
  range: SourceRange,
  scope: string,
  aliases: ReadonlySet<string>
): Map<string, string> {
  const canonical = new Map<string, string>();
  for (const name of aliases) canonical.set(name, name);
  for (const name of range.requestNames) canonical.set(name, name);
  let changed = true;
  const assignments = declarationAssignments(scope);
  while (changed) {
    changed = false;
    for (const assignment of assignments) {
      if (assignment.names.length !== 1) continue;
      const origin =
        /^\s*([A-Za-z_$][\w$]*)(?:\s*\.\s*clone\s*\(\s*\))?\s*$/.exec(
          assignment.expression
        )?.[1];
      const alias = assignment.names[0];
      const canonicalOrigin = origin ? canonical.get(origin) : undefined;
      if (
        alias &&
        canonicalOrigin &&
        canonical.get(alias) !== canonicalOrigin
      ) {
        canonical.set(alias, canonicalOrigin);
        changed = true;
      }
    }
  }
  return canonical;
}

function rawBodyIdentity(
  expression: string,
  rawNames: ReadonlyMap<string, string>,
  requestNames: ReadonlyMap<string, string>
): string | undefined {
  const identifier = /^\s*(?:await\s+)?([A-Za-z_$][\w$]*)\s*$/.exec(
    expression
  )?.[1];
  if (identifier) {
    return (
      rawNames.get(identifier) ??
      (requestNames.has(identifier)
        ? `request:${requestNames.get(identifier)}`
        : undefined)
    );
  }

  const requestBody =
    /\b([A-Za-z_$][\w$]*(?:\s*\.\s*req)?)(?:\s*\.\s*clone\s*\(\s*\))*\s*\.\s*(?:text|arrayBuffer|body|rawBody)\b/i.exec(
      expression
    );
  if (requestBody?.[1]) {
    const compact = requestBody[1].replace(/\s+/g, "");
    if (compact.endsWith(".req")) return `request:${compact}`;
    const canonical = requestNames.get(compact);
    if (canonical) return `request:${canonical}`;
  }

  for (const [name, identity] of rawNames) {
    const identityPreservingWrapper = new RegExp(
      `^\\s*(?:await\\s+)?(?:Buffer\\s*\\.\\s*from\\s*\\(\\s*|new\\s+Uint8Array\\s*\\(\\s*)?${name}\\s*\\)?\\s*$`
    );
    if (identityPreservingWrapper.test(expression)) return identity;
  }
  return undefined;
}

function rawBodyNames(
  scope: string,
  requestNames: ReadonlyMap<string, string>
): Map<string, string> {
  const names = new Map<string, string>();
  const assignments = declarationAssignments(scope);
  let changed = true;
  while (changed) {
    changed = false;
    for (const assignment of assignments) {
      const identity = rawBodyIdentity(
        assignment.expression,
        names,
        requestNames
      );
      if (!identity) continue;
      const derivedNames =
        assignment.rawBodyBindingNames.length > 0
          ? assignment.rawBodyBindingNames
          : assignment.names;
      if (
        assignment.destructured &&
        assignment.rawBodyBindingNames.length === 0
      ) {
        continue;
      }
      for (const name of derivedNames) {
        if (names.get(name) !== identity) {
          names.set(name, identity);
          changed = true;
        }
      }
    }
  }
  return names;
}

type StripeClientTrust = ReadonlyMap<string, boolean>;

function stripeClientDeclarationEvents(source: string): readonly Readonly<{
  index: number;
  name: "stripe" | "stripeClient";
  expression?: string;
}>[] {
  const events: {
    index: number;
    name: "stripe" | "stripeClient";
    expression?: string;
  }[] = [];
  const assignments = declarationAssignments(source);
  for (const assignment of assignments) {
    for (const declaredName of assignment.names) {
      if (declaredName !== "stripe" && declaredName !== "stripeClient") {
        continue;
      }
      events.push({
        index: assignment.index,
        name: declaredName,
        expression: assignment.expression
      });
    }
  }
  const simpleDeclaration = /\b(?:const|let|var)\s+(stripe|stripeClient)\b/g;
  let match: RegExpExecArray | null;
  while ((match = simpleDeclaration.exec(source)) !== null) {
    const matchIndex = match.index;
    const name = match[1];
    if (name !== "stripe" && name !== "stripeClient") continue;
    if (
      events.some((event) => event.index === matchIndex && event.name === name)
    ) {
      continue;
    }
    events.push({ index: matchIndex, name });
  }
  return events.sort((left, right) => left.index - right.index);
}

function trustedStripeClientInitializer(
  expression: string,
  trust: StripeClientTrust
): boolean {
  if (/^\s*(?:new\s+)?Stripe(?:\s*<[\s\S]{0,1000}>)?\s*\(/.test(expression)) {
    return true;
  }
  const alias = /^\s*(?:this\s*\.\s*)?(stripe|stripeClient)\s*$/.exec(
    expression
  )?.[1];
  return alias ? (trust.get(alias) ?? true) : false;
}

function topLevelStripeClientTrust(
  source: string,
  ranges: readonly SourceRange[]
): Map<string, boolean> {
  const trust = new Map<string, boolean>();
  const functionIntervals: { start: number; end: number }[] = [];
  for (const range of [...ranges].sort(
    (left, right) => left.start - right.start
  )) {
    const previous = functionIntervals.at(-1);
    if (previous && range.start <= previous.end) {
      previous.end = Math.max(previous.end, range.end);
    } else {
      functionIntervals.push({ start: range.start, end: range.end });
    }
  }
  const importStatement = /\bimport\s+([\s\S]{1,1000}?)\s+from\b/g;
  let imported: RegExpExecArray | null;
  while ((imported = importStatement.exec(source)) !== null) {
    const clause = (imported[1] ?? "").trim().replace(/^type\s+/, "");
    const defaultBinding = clause.split(",")[0]?.trim();
    if (defaultBinding === "stripe" || defaultBinding === "stripeClient") {
      trust.set(defaultBinding, false);
    }
    const namespaceBinding = /\*\s+as\s+(stripe|stripeClient)\b/.exec(
      clause
    )?.[1];
    if (namespaceBinding === "stripe" || namespaceBinding === "stripeClient") {
      trust.set(namespaceBinding, false);
    }
    const namedBindings = /\{([\s\S]*)\}/.exec(clause)?.[1] ?? "";
    for (const binding of namedBindings.split(",")) {
      const names = binding
        .trim()
        .replace(/^type\s+/, "")
        .split(/\s+as\s+/);
      const localName = (names[1] ?? names[0])?.trim();
      if (localName === "stripe" || localName === "stripeClient") {
        trust.set(localName, false);
      }
    }
  }
  let intervalCursor = 0;
  for (const event of stripeClientDeclarationEvents(source)) {
    while (
      (functionIntervals[intervalCursor]?.end ?? Number.POSITIVE_INFINITY) <=
      event.index
    ) {
      intervalCursor += 1;
    }
    const interval = functionIntervals[intervalCursor];
    if (
      interval &&
      interval.start < event.index &&
      event.index < interval.end
    ) {
      continue;
    }
    trust.set(
      event.name,
      event.expression
        ? trustedStripeClientInitializer(event.expression, trust)
        : false
    );
  }
  return trust;
}

function stripeVerifierClientTrusted(
  clientExpression: string,
  trust: StripeClientTrust
): boolean {
  const compact = clientExpression.replace(/\s+/g, "");
  if (compact.startsWith("this.")) return true;
  if (compact !== "stripe" && compact !== "stripeClient") return false;
  return trust.get(compact) ?? true;
}

function stripeVerifierExpression(global = false): RegExp {
  return new RegExp(
    `\\b((?:this\\s*\\.\\s*)?(?:stripe|stripeClient))\\s*\\.\\s*webhooks\\s*\\.\\s*(?:constructEvent(?:Async)?|signature\\s*\\.\\s*verifyHeader(?:Async)?)\\s*\\(`,
    global ? "g" : ""
  );
}

function catchBodyTerminates(body: string): boolean {
  let parentheses = 0;
  let brackets = 0;
  let braces = 0;
  let statementStart = 0;
  const statements: string[] = [];
  const pushStatement = (end: number): void => {
    const statement = body.slice(statementStart, end).trim();
    if (statement) statements.push(statement);
    statementStart = end + 1;
  };
  for (let index = 0; index < body.length; index += 1) {
    const character = body[index];
    if (character === "(") parentheses += 1;
    else if (character === ")") parentheses = Math.max(0, parentheses - 1);
    else if (character === "[") brackets += 1;
    else if (character === "]") brackets = Math.max(0, brackets - 1);
    else if (character === "{") braces += 1;
    else if (character === "}") braces = Math.max(0, braces - 1);
    else if (
      (character === ";" || character === "\n" || character === "\r") &&
      parentheses === 0 &&
      brackets === 0 &&
      braces === 0
    ) {
      pushStatement(index);
    }
  }
  const trailing = body.slice(statementStart).trim();
  if (trailing) statements.push(trailing);
  const finalStatement = statements.at(-1) ?? "";
  if (!/^(?:return\b|throw\b)/i.test(finalStatement)) return false;
  const previousStatement = statements.at(-2) ?? "";
  return !/^(?:(?:if|for|while|with)\b[\s\S]*\)|else(?:\s+if\b[\s\S]*\))?)\s*$/i.test(
    previousStatement
  );
}

function verifierGatesUse(
  scope: string,
  verifierPosition: number,
  usePosition: number
): boolean {
  if (verifierPosition >= usePosition) return false;
  const tryStatement = /\btry\s*\{/gi;
  let match: RegExpExecArray | null;
  while ((match = tryStatement.exec(scope)) !== null) {
    if (match.index >= verifierPosition) break;
    const tryOpen = match.index + match[0].lastIndexOf("{");
    const tryClose = matchingCloseBrace(scope, tryOpen);
    if (
      tryClose < 0 ||
      verifierPosition <= tryOpen ||
      verifierPosition >= tryClose ||
      usePosition < tryClose
    ) {
      continue;
    }
    const catchHeader = /^\s*catch(?:\s*\([^)]*\))?\s*\{/i.exec(
      scope.slice(tryClose + 1, Math.min(scope.length, tryClose + 2000))
    );
    if (!catchHeader) continue;
    const catchOpen =
      tryClose + 1 + catchHeader.index + catchHeader[0].lastIndexOf("{");
    const catchClose = matchingCloseBrace(scope, catchOpen);
    if (catchClose < 0 || usePosition <= catchClose) return false;
    const catchBody = scope.slice(catchOpen + 1, catchClose);
    if (!catchBodyTerminates(catchBody)) return false;
  }
  return true;
}

function verifierPositionsByIdentity(
  scope: string,
  rawNames: ReadonlyMap<string, string>,
  requestNames: ReadonlyMap<string, string>,
  initialClientTrust: StripeClientTrust,
  parameterBindings: readonly (readonly string[])[]
): Map<string, number[]> {
  const positions = new Map<string, number[]>();
  const clientTrust = new Map(initialClientTrust);
  for (const binding of parameterBindings.flat()) {
    if (binding === "stripe" || binding === "stripeClient") {
      clientTrust.set(binding, false);
    }
  }
  const clientDeclarations = stripeClientDeclarationEvents(scope);
  let clientDeclarationCursor = 0;
  const verifier = stripeVerifierExpression(true);
  let match: RegExpExecArray | null;
  while ((match = verifier.exec(scope)) !== null) {
    while (
      (clientDeclarations[clientDeclarationCursor]?.index ??
        Number.POSITIVE_INFINITY) < match.index
    ) {
      const declaration = clientDeclarations[clientDeclarationCursor];
      if (declaration) {
        clientTrust.set(
          declaration.name,
          declaration.expression
            ? trustedStripeClientInitializer(
                declaration.expression,
                clientTrust
              )
            : false
        );
      }
      clientDeclarationCursor += 1;
    }
    const clientExpression = match[1];
    if (
      !clientExpression ||
      !stripeVerifierClientTrusted(clientExpression, clientTrust)
    ) {
      continue;
    }
    const open = match.index + match[0].lastIndexOf("(");
    const close = matchingCloseParenthesis(scope, open);
    const firstArgument = splitTopLevelValues(
      scope.slice(
        open + 1,
        close < 0 ? Math.min(scope.length, open + 4000) : close
      )
    )[0];
    const identity = firstArgument
      ? rawBodyIdentity(firstArgument, rawNames, requestNames)
      : undefined;
    if (!identity) continue;
    const existing = positions.get(identity) ?? [];
    existing.push(match.index);
    positions.set(identity, existing);
  }
  return positions;
}

function scanStripeWebhook(
  file: ScanFile,
  source: string,
  collector: BoundedMatchCollector
): void {
  const lowerPath = file.path.toLowerCase();
  const ranges = functionBodyRanges(source);
  const aliases = requestAliasesByScope(source, ranges);
  const requestDataNames = requestDataNamesByScope(source, ranges, aliases);
  const namedHandlers = namedStripeWebhookHandlers(file.content, source);
  const initialClientTrust = topLevelStripeClientTrust(source, ranges);
  const addFinding = (index: number): boolean =>
    collector.add({
      file,
      index,
      rule: repositoryRules.stripeWebhook
    });

  for (const range of ranges) {
    if (!collector.canScan(repositoryRules.stripeWebhook)) break;
    const key = `function:${range.start}:${range.end}`;
    const scope = scopeForMatch(source, range.start + 1, ranges);
    const dataNames = requestDataNames.get(key) ?? new Set<string>();
    const handlerPaths = routePaths(
      file.content,
      source,
      range.headerStart,
      range.start
    );
    const routeIsStripeWebhook = handlerPaths.some(stripeWebhookRoute);
    const routeIsWebhook = handlerPaths.some((path) =>
      /(?:webhook|[-_.]?hook(?:s)?(?:[/_.-]|$))/i.test(path)
    );
    const routeIsStripe = handlerPaths.some((path) => /stripe/i.test(path));
    const controllerPath = enclosingControllerPath(
      file.content,
      source,
      range.start
    );
    const controllerIsWebhook = /(?:webhook|hooks?)/i.test(
      controllerPath ?? ""
    );
    const controllerIsStripe = /stripe/i.test(controllerPath ?? "");
    const typedStripeEvent =
      range.stripeEventDataNames.length > 0 ||
      /\bStripe\s*\.\s*Event\b/.test(scope.content);
    const localStripeVerifier = stripeVerifierExpression().test(scope.content);
    const bodyHasEventSemantics =
      range.requestBodyHasEventType ||
      [...dataNames].some((name) =>
        new RegExp(
          `\\b${name}\\s*(?:\\.\\s*type\\b|\\[\\s*["']type["']\\s*\\])`,
          "i"
        ).test(scope.content)
      );
    const fileIsDedicatedStripeWebhook =
      lowerPath.includes("stripe") &&
      /(?:webhook|stripe[-_.]?hook)/.test(lowerPath);
    const nextStripeRoute =
      /(?:^|\/)stripe\/route\.[a-z0-9]+$/i.test(lowerPath) &&
      /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/i.test(range.name ?? "") &&
      bodyHasEventSemantics;
    const namedExpressHandler =
      range.name !== undefined && namedHandlers.has(range.name);
    const functionNameIsWebhook =
      /(?:stripe.*(?:webhook|hook)|(?:webhook|hook).*stripe)/i.test(
        range.name ?? ""
      );
    const localRouteHandler =
      routeIsStripeWebhook ||
      (routeIsWebhook &&
        (routeIsStripe ||
          controllerIsStripe ||
          lowerPath.includes("stripe"))) ||
      (routeIsStripe &&
        (controllerIsWebhook || /(?:webhook|hooks?)/.test(lowerPath)));
    const enclosingStripeEventController =
      range.requestBodyHasEventType &&
      /(?:Stripe[\w$]*(?:Event|Webhook)|(?:Event|Webhook)[\w$]*Stripe)/i.test(
        enclosingClassName(source, range.start) ?? ""
      );
    const dedicatedHandler =
      fileIsDedicatedStripeWebhook &&
      (range.exported ||
        /(?:webhook|handler|^(?:GET|POST|PUT|PATCH|DELETE)$)/i.test(
          range.name ?? ""
        ));
    const stripeWebhookHandler =
      typedStripeEvent ||
      localStripeVerifier ||
      namedExpressHandler ||
      localRouteHandler ||
      enclosingStripeEventController ||
      nextStripeRoute ||
      functionNameIsWebhook ||
      dedicatedHandler;
    if (!stripeWebhookHandler) continue;

    if (range.requestDataNames.length > 0) {
      if (!addFinding(range.start)) break;
      continue;
    }

    const requestAliases = aliases.get(key) ?? new Set<string>();
    const canonicalRequests = canonicalRequestNames(
      range,
      scope.content,
      requestAliases
    );
    const rawNames = rawBodyNames(scope.content, canonicalRequests);
    const verifiers = verifierPositionsByIdentity(
      scope.content,
      rawNames,
      canonicalRequests,
      initialClientTrust,
      range.parameterBindings
    );
    let unsafeIndex: number | undefined;
    let match: RegExpExecArray | null;
    const decodedRequest =
      /\b([A-Za-z_$][\w$]*(?:\s*\.\s*req)?)(?:\s*\.\s*clone\s*\(\s*\))*\s*\.\s*(?:json(?:\s*<[^<>\n]{1,500}>)?|formData|valid)\s*\(/gi;
    while ((match = decodedRequest.exec(scope.content)) !== null) {
      const matchIndex = match.index;
      const base = match[1]?.replace(/\s+/g, "");
      const identity = base?.endsWith(".req")
        ? `request:${base}`
        : base && canonicalRequests.has(base)
          ? `request:${canonicalRequests.get(base)}`
          : undefined;
      if (!identity) continue;
      if (
        !(verifiers.get(identity) ?? []).some((position) =>
          verifierGatesUse(scope.content, position, matchIndex)
        )
      ) {
        unsafeIndex = matchIndex;
        break;
      }
    }
    const jsonParse = /\bJSON\s*\.\s*parse\s*\(/gi;
    while (
      unsafeIndex === undefined &&
      (match = jsonParse.exec(scope.content)) !== null
    ) {
      const matchIndex = match.index;
      const open = match.index + match[0].lastIndexOf("(");
      const close = matchingCloseParenthesis(scope.content, open);
      const argument = splitTopLevelValues(
        scope.content.slice(
          open + 1,
          close < 0 ? Math.min(scope.content.length, open + 4000) : close
        )
      )[0];
      const identity = argument
        ? rawBodyIdentity(argument, rawNames, canonicalRequests)
        : undefined;
      if (!identity) continue;
      if (
        !(verifiers.get(identity) ?? []).some((position) =>
          verifierGatesUse(scope.content, position, matchIndex)
        )
      ) {
        unsafeIndex = matchIndex;
      }
    }

    const directRawBody =
      /\b([A-Za-z_$][\w$]*(?:\s*\.\s*req)?)(?:\s*\.\s*clone\s*\(\s*\))*\s*\.\s*(?:text\s*\(|arrayBuffer\s*\(|body\b|rawBody\b)/gi;
    while (
      unsafeIndex === undefined &&
      (match = directRawBody.exec(scope.content)) !== null
    ) {
      const matchIndex = match.index;
      const prefix = scope.content.slice(
        Math.max(0, matchIndex - 300),
        matchIndex
      );
      if (/\b(?:const|let|var)\b[^;]{0,250}=\s*(?:await\s+)?$/i.test(prefix)) {
        continue;
      }
      const base = match[1]?.replace(/\s+/g, "");
      const identity = base?.endsWith(".req")
        ? `request:${base}`
        : base && canonicalRequests.has(base)
          ? `request:${canonicalRequests.get(base)}`
          : undefined;
      if (
        identity &&
        !(verifiers.get(identity) ?? []).some((position) =>
          verifierGatesUse(scope.content, position, matchIndex)
        )
      ) {
        unsafeIndex = matchIndex;
      }
    }

    if (unsafeIndex === undefined && rawNames.size > 0) {
      for (const identity of new Set(rawNames.values())) {
        const verifierPositions = verifiers.get(identity) ?? [];
        if (verifierPositions.length === 0) {
          const rawReference = [...rawNames.keys()]
            .map((name) => new RegExp(`\\b${name}\\b`, "g").exec(scope.content))
            .filter(
              (candidate): candidate is RegExpExecArray => candidate !== null
            )
            .sort((left, right) => left.index - right.index)[0];
          unsafeIndex = rawReference?.index ?? 0;
          break;
        }
        let firstUse = Number.POSITIVE_INFINITY;
        for (const [name, rawIdentity] of rawNames) {
          if (rawIdentity !== identity) continue;
          const eventUse = new RegExp(
            `\\b${name}\\s*(?:\\.\\s*type\\b|\\[\\s*["']type["']\\s*\\])`,
            "gi"
          ).exec(scope.content);
          if (eventUse) firstUse = Math.min(firstUse, eventUse.index);
          const sensitiveUse = new RegExp(
            `\\b(?:grant|fulfill|entitle|process|handle|dispatch|persist|update|create|save|sync|apply|record)[A-Za-z0-9_$]*\\s*\\([^)]*\\b${name}\\b`,
            "gi"
          ).exec(scope.content);
          if (sensitiveUse) firstUse = Math.min(firstUse, sensitiveUse.index);
          const returned = new RegExp(`\\breturn\\s+${name}\\b`, "gi").exec(
            scope.content
          );
          if (returned) firstUse = Math.min(firstUse, returned.index);
        }
        if (
          Number.isFinite(firstUse) &&
          !verifierPositions.some((position) =>
            verifierGatesUse(scope.content, position, firstUse)
          )
        ) {
          unsafeIndex = firstUse;
          break;
        }
      }
    }
    if (unsafeIndex !== undefined && !addFinding(range.start + unsafeIndex)) {
      break;
    }
  }
}

function scanClientControlledPrice(
  file: ScanFile,
  source: string,
  collector: BoundedMatchCollector
): void {
  const ranges = functionBodyRanges(source);
  const requestAliases = requestAliasesByScope(source, ranges);
  const taintNames = requestDataNamesByScope(source, ranges, requestAliases);
  const rangesByName = new Map<string, SourceRange[]>();
  for (const range of ranges) {
    if (!range.name) continue;
    const named = rangesByName.get(range.name) ?? [];
    named.push(range);
    rangesByName.set(range.name, named);
  }

  const initialCallerKeys = new Set(
    [...taintNames].filter(([, names]) => names.size > 0).map(([key]) => key)
  );
  const inducedTargets = new Set<string>();
  for (const caller of ranges) {
    const callerKey = `function:${caller.start}:${caller.end}`;
    if (!initialCallerKeys.has(callerKey)) continue;
    const callerTaint = taintNames.get(callerKey) ?? new Set<string>();
    const callerScope = scopeForMatch(source, caller.start + 1, ranges).content;
    const directCall =
      /(?:^|[^\w$.])(?:(this)\s*\.\s*)?(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g;
    let call: RegExpExecArray | null;
    while ((call = directCall.exec(callerScope)) !== null) {
      const receiver = call[1];
      const qualifier = call[2];
      const name = call[3];
      const candidates = name ? rangesByName.get(name) : undefined;
      const callerClass = enclosingClassName(source, caller.start);
      const targets = candidates?.filter((target) => {
        const targetClass = enclosingClassName(source, target.start);
        if (qualifier) {
          return targetClass?.toLowerCase() === qualifier.toLowerCase();
        }
        return receiver === "this"
          ? callerClass !== undefined && targetClass === callerClass
          : targetClass === undefined;
      });
      if (!targets || targets.length > 8) continue;
      const open = call.index + call[0].lastIndexOf("(");
      const close = matchingCloseParenthesis(callerScope, open);
      if (close < 0) continue;
      const arguments_ = splitTopLevelValues(
        callerScope.slice(open + 1, close)
      );
      for (const target of targets) {
        if (target.start === caller.start) continue;
        const targetKey = `function:${target.start}:${target.end}`;
        const targetTaint = taintNames.get(targetKey) ?? new Set<string>();
        let induced = false;
        for (let index = 0; index < arguments_.length; index += 1) {
          const argument = arguments_[index] ?? "";
          if (
            trustedPriceResolver(argument) ||
            !expressionUsesAnyName(argument, callerTaint)
          ) {
            continue;
          }
          for (const binding of target.parameterBindings[index] ?? []) {
            if (!targetTaint.has(binding)) {
              targetTaint.add(binding);
              induced = true;
            }
          }
        }
        if (induced) {
          taintNames.set(targetKey, targetTaint);
          inducedTargets.add(targetKey);
        }
      }
    }
  }

  for (const target of ranges) {
    const targetKey = `function:${target.start}:${target.end}`;
    if (!inducedTargets.has(targetKey)) continue;
    const names = taintNames.get(targetKey) ?? new Set<string>();
    const scope = scopeForMatch(source, target.start + 1, ranges).content;
    const assignments = declarationAssignments(scope);
    let changed = true;
    while (changed) {
      changed = false;
      for (const assignment of assignments) {
        if (
          trustedPriceResolver(assignment.expression) ||
          !expressionUsesAnyName(assignment.expression, names)
        ) {
          continue;
        }
        for (const name of assignment.names) {
          if (!names.has(name)) {
            names.add(name);
            changed = true;
          }
        }
      }
    }
  }

  const paymentCreate =
    /(checkout\s*\.\s*sessions|paymentIntents|charges)\s*\.\s*create\s*\(/gi;
  const sinkProperty =
    /(?:\b(unit_amount|unit_amount_decimal|amount|currency|price|discounts|line_items|price_data)\b|["'](unit_amount|unit_amount_decimal|amount|currency|price|discounts|line_items|price_data)["'])\s*:/gi;
  const shorthandSink =
    /(?:^|[,{])\s*(unit_amount|unit_amount_decimal|amount|currency|price|discounts|line_items|price_data)\s*(?=[,}])/gi;
  const topLevelDeclarations = topLevelVariableDeclarations(source, ranges);
  const declaredTopLevelNames = new Set<string>();
  let declarationCursor = 0;
  let match: RegExpExecArray | null;
  while (
    collector.canScan(repositoryRules.clientPrice) &&
    (match = paymentCreate.exec(source)) !== null
  ) {
    while (
      (topLevelDeclarations[declarationCursor]?.index ??
        Number.POSITIVE_INFINITY) < match.index
    ) {
      for (const name of topLevelDeclarations[declarationCursor]?.names ?? []) {
        declaredTopLevelNames.add(name);
      }
      declarationCursor += 1;
    }
    const checkoutSession = /checkout/i.test(match[1] ?? "");
    const supportedSink = (property: string): boolean =>
      checkoutSession
        ? property !== "amount"
        : property === "amount" || property === "currency";
    const range = rangeForMatch(ranges, match.index);
    const key = range ? `function:${range.start}:${range.end}` : undefined;
    const names = key
      ? (taintNames.get(key) ?? new Set<string>())
      : new Set(
          ["body", "data", "input", "payload", "req", "request"].filter(
            (name) => !declaredTopLevelNames.has(name)
          )
        );
    const open = match.index + match[0].lastIndexOf("(");
    const close = matchingCloseParenthesis(source, open);
    const argumentSource = source.slice(
      open + 1,
      close < 0 ? Math.min(source.length, open + 20_000) : close
    );
    const allowedSinkPath = (property: string, index: number): boolean => {
      const ancestors = objectPropertyAncestors(argumentSource, index);
      if (ancestors.includes("metadata")) return false;
      return (
        property !== "price" ||
        ancestors.length === 0 ||
        ancestors.includes("line_items")
      );
    };
    const firstArgument = splitTopLevelValues(argumentSource)[0]?.trim() ?? "";
    const requestDecoder =
      /^\s*(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*req)?)(?:\s*\.\s*clone\s*\(\s*\))*\s*\.\s*(?:json(?:\s*<[^<>\n]{1,500}>)?|formData|valid)\s*\(/i.exec(
        firstArgument
      );
    const decoderBase = requestDecoder?.[1]?.replace(/\s+/g, "");
    const scopedRequestNames = key
      ? (requestAliases.get(key) ?? new Set<string>())
      : names;
    const directRequestInput =
      decoderBase !== undefined &&
      (decoderBase.endsWith(".req") || scopedRequestNames.has(decoderBase));
    const directTaintedObject =
      firstArgument !== "" &&
      !/^[{[]/.test(firstArgument) &&
      !trustedPriceResolver(firstArgument) &&
      expressionUsesAnyName(firstArgument, names);
    let tainted = directRequestInput || directTaintedObject;
    if (!tainted) {
      tainted = [
        ...argumentSource.matchAll(/\.\.\.\s*([A-Za-z_$][\w$]*)/g)
      ].some(
        (spread) =>
          spread[1] !== undefined &&
          names.has(spread[1]) &&
          !objectPropertyAncestors(argumentSource, spread.index ?? 0).includes(
            "metadata"
          )
      );
    }
    sinkProperty.lastIndex = 0;
    let sinkMatch: RegExpExecArray | null;
    while (
      !tainted &&
      (sinkMatch = sinkProperty.exec(argumentSource)) !== null
    ) {
      const property = (sinkMatch[1] ?? sinkMatch[2])?.toLowerCase();
      if (
        !property ||
        !supportedSink(property) ||
        !allowedSinkPath(property, sinkMatch.index)
      ) {
        continue;
      }
      const expression = propertyValueExpression(
        argumentSource,
        sinkMatch.index + sinkMatch[0].length
      );
      tainted = expressionUsesAnyName(expression, names);
    }
    shorthandSink.lastIndex = 0;
    while (
      !tainted &&
      (sinkMatch = shorthandSink.exec(argumentSource)) !== null
    ) {
      const name = sinkMatch[1]?.toLowerCase();
      const propertyIndex =
        sinkMatch.index + sinkMatch[0].toLowerCase().lastIndexOf(name ?? "");
      tainted =
        name !== undefined &&
        supportedSink(name) &&
        allowedSinkPath(name, propertyIndex) &&
        names.has(name);
    }
    if (
      tainted &&
      !collector.add({
        file,
        index: open,
        rule: repositoryRules.clientPrice
      })
    ) {
      break;
    }
  }
}

function scanAiBudgets(
  file: ScanFile,
  source: string,
  collector: BoundedMatchCollector
): void {
  const modelCall =
    /(?:chat\s*\.\s*completions\s*\.\s*create|responses\s*\.\s*create|messages\s*\.\s*create|mistral\s*\.\s*chat\s*\.\s*complete)\s*\(/gi;
  const outputBudget =
    /\b(?:max_tokens|maxTokens|max_output_tokens|maxOutputTokens)\b/i;
  const ranges = functionBodyRanges(source);
  const checkedScopes = new Set<string>();
  let match: RegExpExecArray | null;
  while (
    collector.canScan(repositoryRules.aiBudget) &&
    (match = modelCall.exec(source)) !== null
  ) {
    const scope = scopeForMatch(source, match.index, ranges);
    if (checkedScopes.has(scope.key)) continue;
    checkedScopes.add(scope.key);
    if (outputBudget.test(scope.content)) continue;
    if (
      !collector.add({
        file,
        index: match.index,
        rule: repositoryRules.aiBudget
      })
    ) {
      break;
    }
  }
}

function scanFramework(file: ScanFile, collector: BoundedMatchCollector): void {
  const source = maskCodeLiteralsAndComments(file.content, true);
  if (
    /(?:firestore|storage|database)\.rules$/i.test(file.path) ||
    /rules_version\s*=/.test(source)
  ) {
    scanWrappedTrueLiteral(
      file,
      repositoryRules.firebaseOpen,
      /\ballow\s+(?:read|write|create|update|delete)(?:\s*,\s*(?:read|write|create|update|delete))*\s*:\s*if\b/gi,
      collector,
      source,
      0,
      true
    );
  }
  scanStripeWebhook(file, source, collector);
  scanClientControlledPrice(file, source, collector);
  scanAiBudgets(file, source, collector);
}

function incompleteCoverageReason(
  locale: Locale,
  files: SelectedRepositoryFiles,
  collector: BoundedMatchCollector
): string | undefined {
  const matchLimitReached =
    collector.engineLimitExceeded || collector.exceededRuleIds.size > 0;
  if (files.omittedFileCount === 0 && !matchLimitReached) return undefined;

  const reasons: string[] = [];
  if (files.omittedFileCount > 0) {
    reasons.push(
      locale === "de"
        ? `${files.omittedFileCount} Dateien wurden ausgelassen (${files.omissionReasons.join(", ") || "nicht angegebener Grund"}).`
        : `${files.omittedFileCount} files were omitted (${files.omissionReasons.join(", ") || "unspecified reason"}).`
    );
  }
  if (collector.engineLimitExceeded) {
    reasons.push(
      locale === "de"
        ? `Das Engine Limit von ${files.limits.maxFindings} Befunden wurde überschritten.`
        : `The per-engine limit of ${files.limits.maxFindings} findings was exceeded.`
    );
  }
  if (collector.exceededRuleIds.size > 0) {
    const ruleIds = [...collector.exceededRuleIds].sort().join(", ");
    reasons.push(
      locale === "de"
        ? `Das Regellimit von ${files.limits.maxFindingsPerRule} Befunden wurde überschritten: ${ruleIds}.`
        : `The per-rule limit of ${files.limits.maxFindingsPerRule} findings was exceeded: ${ruleIds}.`
    );
  }
  return reasons.join(" ");
}

function isIntentionallyVulnerableFixture(path: string): boolean {
  const normalized = path.replaceAll("\\", "/");
  return /(?:^|\/)fixtures\/(?:[^/]+\/)*vulnerable(?:\/|$)/i.test(normalized);
}

export async function scanFirstPartyRepository(
  input: RepositoryScanInput,
  locale: Locale = "en"
): Promise<EngineResult> {
  const selected = selectRepositoryScanFiles({
    ...input,
    files: input.files.filter(
      (file) => !isIntentionallyVulnerableFixture(file.path)
    )
  });
  const collector = new BoundedMatchCollector(
    selected.limits.maxFindings,
    selected.limits.maxFindingsPerRule
  );
  for (const file of selected.files) {
    if (collector.limitReached()) break;
    const sqlFile = file.path.toLowerCase().endsWith(".sql");
    if (sqlFile) {
      scanSql(file, collector);
      if (collector.limitReached()) break;
      scanSecrets(file, collector);
    } else {
      scanSecrets(file, collector);
      if (collector.limitReached()) break;
      scanSql(file, collector);
    }
    if (collector.limitReached()) break;
    scanFramework(file, collector);
  }
  const coverageReason = incompleteCoverageReason(locale, selected, collector);
  return {
    engine: { name: "vybentis-repository", version: "1.0.0" },
    coverage: coverageReason ? "incomplete" : "completed",
    ...(coverageReason ? { coverageReason } : {}),
    findings: collector.matches.map((match) =>
      rawFinding(match, locale, input.observedAt)
    )
  };
}
