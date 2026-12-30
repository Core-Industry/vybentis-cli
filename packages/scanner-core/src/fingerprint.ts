import { createHash } from "node:crypto";

import type { FindingEvidence, RawFinding } from "@vybentis/contracts";

function normalizeAssetIdentity(value: string): string {
  return value.trim().replaceAll("\\", "/").replace(/^\.\//, "");
}

export function escapeFindingIdentityComponent(value: string): string {
  return value
    .replaceAll("%", "%25")
    .replaceAll("\u001d", "%1D")
    .replaceAll("\u001e", "%1E")
    .replaceAll("\u001f", "%1F");
}

function compareUtf8Bytes(left: string, right: string): number {
  return Buffer.compare(Buffer.from(left, "utf8"), Buffer.from(right, "utf8"));
}

const repositoryEngines = new Set([
  "vybentis-repository",
  "vybentis_public_env",
  "gitleaks",
  "osv-scanner",
  "opengrep"
]);

export type FindingScope = "public_url" | "repository";

export type FindingIdentityInput = Pick<
  RawFinding,
  "ruleId" | "ruleVersion" | "engine" | "evidence"
>;

export function canonicalFindingScope(
  finding: Pick<FindingIdentityInput, "engine" | "evidence">
): FindingScope {
  return repositoryEngines.has(finding.engine.name) ||
    finding.evidence.some((evidence) => evidence.kind.startsWith("repository"))
    ? "repository"
    : "public_url";
}

export function canonicalFindingEvidenceAnchor(
  evidence: Pick<
    FindingEvidence,
    "kind" | "assetIdentity" | "stableLocation" | "hash"
  >
): string {
  return [
    escapeFindingIdentityComponent(evidence.kind),
    escapeFindingIdentityComponent(
      normalizeAssetIdentity(evidence.assetIdentity)
    ),
    escapeFindingIdentityComponent(
      normalizeAssetIdentity(evidence.stableLocation).replace(
        /:\d+(?::\d+)?$/,
        ""
      )
    )
  ].join("\u001e");
}

export function canonicalFindingSnapshotEvidenceAnchor(
  evidence: Pick<
    FindingEvidence,
    "kind" | "assetIdentity" | "stableLocation" | "hash"
  >
): string {
  return [
    canonicalFindingEvidenceAnchor(evidence),
    escapeFindingIdentityComponent(evidence.hash ?? "")
  ].join("\u001e");
}

function canonicalFindingMaterial(
  finding: FindingIdentityInput,
  evidenceAnchor: (evidence: FindingEvidence) => string
): string {
  const evidence = finding.evidence
    .map(evidenceAnchor)
    .sort(compareUtf8Bytes)
    .join("\u001d");

  return [
    escapeFindingIdentityComponent(finding.ruleId),
    escapeFindingIdentityComponent(finding.ruleVersion),
    escapeFindingIdentityComponent(canonicalFindingScope(finding)),
    escapeFindingIdentityComponent(finding.engine.name),
    escapeFindingIdentityComponent(finding.engine.version),
    evidence
  ].join("\u001f");
}

export function canonicalFindingIdentityMaterial(
  finding: FindingIdentityInput
): string {
  return canonicalFindingMaterial(finding, canonicalFindingEvidenceAnchor);
}

export function canonicalFindingSnapshotFingerprintMaterial(
  finding: FindingIdentityInput
): string {
  return canonicalFindingMaterial(
    finding,
    canonicalFindingSnapshotEvidenceAnchor
  );
}

export function canonicalFindingIdentity(
  finding: FindingIdentityInput
): `sha256:${string}` {
  const digest = createHash("sha256")
    .update(canonicalFindingIdentityMaterial(finding), "utf8")
    .digest("hex");

  return `sha256:${digest}`;
}

export function fingerprintFinding(
  finding: FindingIdentityInput
): `sha256:${string}` {
  const digest = createHash("sha256")
    .update(canonicalFindingSnapshotFingerprintMaterial(finding), "utf8")
    .digest("hex");

  return `sha256:${digest}`;
}
