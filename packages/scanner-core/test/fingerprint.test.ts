import { createHash } from "node:crypto";

import type { RawFinding } from "@vybentis/contracts";
import { describe, expect, it } from "vitest";

import {
  canonicalFindingEvidenceAnchor,
  canonicalFindingIdentity,
  canonicalFindingIdentityMaterial,
  canonicalFindingSnapshotEvidenceAnchor,
  canonicalFindingSnapshotFingerprintMaterial,
  canonicalFindingScope,
  escapeFindingIdentityComponent,
  fingerprintFinding,
  normalizeFinding
} from "../src/index.js";

const observedAt = "2026-08-23T20:00:00.000Z";

function repositoryFinding(
  overrides: Partial<RawFinding> = {},
  stableLocation = "src/payment.ts:12"
): RawFinding {
  return {
    ruleId: "SEC_SECRET_007",
    ruleVersion: "1.0.0",
    engine: { name: "vybentis-repository", version: "1.0.0" },
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    title: "A Stripe credential is exposed",
    evidence: [
      {
        kind: "repository_source",
        assetIdentity: "./src\\payment.ts",
        location: stableLocation,
        stableLocation,
        excerpt: "[redacted]",
        hash: `sha256:${"a".repeat(64)}`,
        observedAt
      }
    ],
    remediation: {
      summary: "Rotate the credential.",
      verification: ["Rescan the repository."]
    },
    standards: ["CWE-798"],
    ...overrides
  };
}

describe("canonical finding identity", () => {
  it("uses the shared rule, scope, engine and sorted evidence material", () => {
    const finding = repositoryFinding();
    const anchor = [
      "repository_source",
      "src/payment.ts",
      "src/payment.ts"
    ].join("\u001e");
    const material = [
      "SEC_SECRET_007",
      "1.0.0",
      "repository",
      "vybentis-repository",
      "1.0.0",
      anchor
    ].join("\u001f");
    const expected = `sha256:${createHash("sha256").update(material, "utf8").digest("hex")}`;
    const snapshotAnchor = [anchor, `sha256:${"a".repeat(64)}`].join("\u001e");
    const snapshotMaterial = [
      "SEC_SECRET_007",
      "1.0.0",
      "repository",
      "vybentis-repository",
      "1.0.0",
      snapshotAnchor
    ].join("\u001f");
    const expectedFingerprint = `sha256:${createHash("sha256").update(snapshotMaterial, "utf8").digest("hex")}`;

    expect(canonicalFindingScope(finding)).toBe("repository");
    expect(canonicalFindingEvidenceAnchor(finding.evidence[0]!)).toBe(anchor);
    expect(canonicalFindingIdentityMaterial(finding)).toBe(material);
    expect(canonicalFindingIdentity(finding)).toBe(expected);
    expect(canonicalFindingSnapshotEvidenceAnchor(finding.evidence[0]!)).toBe(
      snapshotAnchor
    );
    expect(canonicalFindingSnapshotFingerprintMaterial(finding)).toBe(
      snapshotMaterial
    );
    expect(fingerprintFinding(finding)).toBe(expectedFingerprint);
  });

  it("sorts anchors by UTF-8 bytes for byte-identical PostgreSQL ordering", () => {
    const finding = repositoryFinding({
      evidence: [
        {
          kind: "repository_source",
          assetIdentity: "src/\u{10000}.ts",
          stableLocation: "src/\u{10000}.ts:8",
          observedAt
        },
        {
          kind: "repository_source",
          assetIdentity: "src/\uE000.ts",
          stableLocation: "src/\uE000.ts:4",
          observedAt
        }
      ]
    });
    const privateUseAnchor = [
      "repository_source",
      "src/\uE000.ts",
      "src/\uE000.ts"
    ].join("\u001e");
    const supplementaryAnchor = [
      "repository_source",
      "src/\u{10000}.ts",
      "src/\u{10000}.ts"
    ].join("\u001e");
    const expectedMaterial = [
      "SEC_SECRET_007",
      "1.0.0",
      "repository",
      "vybentis-repository",
      "1.0.0",
      [privateUseAnchor, supplementaryAnchor].join("\u001d")
    ].join("\u001f");

    expect(canonicalFindingIdentityMaterial(finding)).toBe(expectedMaterial);
    expect(canonicalFindingIdentity(finding)).toBe(
      `sha256:${createHash("sha256").update(expectedMaterial, "utf8").digest("hex")}`
    );
  });

  it("escapes identity separators without colliding with literal escape text", () => {
    const separatorInKind = canonicalFindingEvidenceAnchor({
      kind: "a\u001eb",
      assetIdentity: "c",
      stableLocation: "d"
    });
    const separatorInLocation = canonicalFindingEvidenceAnchor({
      kind: "a",
      assetIdentity: "b",
      stableLocation: "c\u001ed"
    });

    expect(separatorInKind).not.toBe(separatorInLocation);
    expect(separatorInKind).toBe("a%1Eb\u001ec\u001ed");
    expect(separatorInLocation).toBe("a\u001eb\u001ec%1Ed");
    expect(escapeFindingIdentityComponent("%1E")).toBe("%251E");
    expect(escapeFindingIdentityComponent("\u001d\u001e\u001f")).toBe(
      "%1D%1E%1F"
    );
  });

  it("survives a source line shift while preserving the displayed locations", () => {
    const before = normalizeFinding(repositoryFinding(), {
      findingId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa01",
      scanId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa02",
      projectId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa03",
      observedAt
    });
    const after = normalizeFinding(
      repositoryFinding({}, "src/payment.ts:87:4"),
      {
        findingId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa04",
        scanId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa05",
        projectId: "018f47a0-7b8b-7ae1-9f30-aaaaaaaaaa03",
        observedAt
      }
    );

    expect(after.fingerprint).toBe(before.fingerprint);
    expect(before.evidence[0]?.location).toBe("src/payment.ts:12");
    expect(after.evidence[0]?.location).toBe("src/payment.ts:87:4");
  });

  it("keeps verification identity stable while a changed evidence hash changes the snapshot fingerprint", () => {
    const before = repositoryFinding();
    const after = repositoryFinding({
      evidence: [
        {
          ...before.evidence[0]!,
          hash: `sha256:${"b".repeat(64)}`
        }
      ]
    });

    expect(canonicalFindingIdentity(after)).toBe(
      canonicalFindingIdentity(before)
    );
    expect(canonicalFindingIdentityMaterial(after)).toBe(
      canonicalFindingIdentityMaterial(before)
    );
    expect(fingerprintFinding(after)).not.toBe(fingerprintFinding(before));
    expect(canonicalFindingSnapshotFingerprintMaterial(after)).not.toBe(
      canonicalFindingSnapshotFingerprintMaterial(before)
    );
  });

  it("keeps distinct assets, rules, engines and scopes distinct", () => {
    const base = repositoryFinding();
    const identities = [
      canonicalFindingIdentity(base),
      canonicalFindingIdentity(
        repositoryFinding({
          evidence: [
            {
              ...base.evidence[0]!,
              assetIdentity: "src/other.ts",
              stableLocation: "src/other.ts:12"
            }
          ]
        })
      ),
      canonicalFindingIdentity(repositoryFinding({ ruleId: "SEC_SECRET_008" })),
      canonicalFindingIdentity(
        repositoryFinding({
          engine: { name: "gitleaks", version: "8.30.0" }
        })
      ),
      canonicalFindingIdentity(
        repositoryFinding({
          engine: {
            name: "vybentis_public_security_headers",
            version: "1.0.0"
          },
          evidence: [
            {
              ...base.evidence[0]!,
              kind: "http_response_header"
            }
          ]
        })
      )
    ];

    expect(new Set(identities).size).toBe(identities.length);
  });
});
