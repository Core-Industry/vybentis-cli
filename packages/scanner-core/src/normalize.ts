import {
  findingSchema,
  rawFindingSchema,
  type Finding,
  type RawFinding
} from "@vybentis/contracts";

import { fingerprintFinding } from "./fingerprint.js";
import {
  redactPotentialSecrets,
  sanitizePublicEvidenceText
} from "./redaction.js";

export type NormalizationContext = Readonly<{
  findingId: string;
  scanId: string;
  projectId: string;
  observedAt: string;
}>;

export function normalizeFinding(
  input: RawFinding,
  context: NormalizationContext
): Finding {
  const rawFinding = rawFindingSchema.parse(input);
  const safeFinding = rawFindingSchema.parse({
    ...rawFinding,
    engine: {
      ...rawFinding.engine,
      name: redactPotentialSecrets(rawFinding.engine.name)
    },
    title: redactPotentialSecrets(rawFinding.title),
    evidence: rawFinding.evidence.map((evidence) => ({
      ...evidence,
      kind: redactPotentialSecrets(evidence.kind),
      assetIdentity: sanitizePublicEvidenceText(evidence.assetIdentity),
      ...(evidence.location
        ? { location: sanitizePublicEvidenceText(evidence.location) }
        : {}),
      stableLocation: sanitizePublicEvidenceText(evidence.stableLocation),
      ...(evidence.excerpt
        ? { excerpt: sanitizePublicEvidenceText(evidence.excerpt) }
        : {})
    })),
    remediation: {
      summary: redactPotentialSecrets(rawFinding.remediation.summary),
      verification: rawFinding.remediation.verification.map((step) =>
        redactPotentialSecrets(step)
      )
    },
    standards: rawFinding.standards.map((standard) =>
      redactPotentialSecrets(standard)
    )
  });

  return findingSchema.parse({
    ...safeFinding,
    id: context.findingId,
    fingerprint: fingerprintFinding(safeFinding),
    scanId: context.scanId,
    projectId: context.projectId,
    state: "open",
    firstSeenAt: context.observedAt,
    lastSeenAt: context.observedAt
  });
}
