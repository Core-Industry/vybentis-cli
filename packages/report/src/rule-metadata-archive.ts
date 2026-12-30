import type { RuleMetadata } from "@vybentis/contracts";
import { allRuleMetadata } from "@vybentis/rules";
import { createHash } from "node:crypto";

const activeRuleMetadataGoldenDigests = {
  "DEP_VULN_001@1.0.0":
    "sha256:e3e6ec7458a4efba29234ace794540f8eec6ccabf4c46a690edac684e910abe8",
  "PAY_PRICE_001@1.0.0":
    "sha256:009fb3f67e3e4ec278cc2087fb3a0088b0c0f7cb06551acefd5530b8f314f98f",
  "PAY_WEBHOOK_001@1.0.0":
    "sha256:9540fccf45e167680a04202a282c514e98ad9795970967078413922f7aef114d",
  "REL_AICOST_001@1.0.0":
    "sha256:18ea1708bcbb41ff78a93f6893904c1411cfdea8c0e1d2cd0bb79cf3d0c0818e",
  "SEC_FIREBASE_001@1.0.0":
    "sha256:1750c95ba572fc77dc4a848ded74e572e277d6c29eb5ae85563c16792f4ca960",
  "SEC_RLS_003@1.0.0":
    "sha256:62c4a695d84c24e1bcd5ba3241dc187c708285479a1cdb41393f54d1f6aec574",
  "SEC_RLS_004@1.0.0":
    "sha256:54508c48161466f3f4fe82fe70adf2250f2f8c6eae8aee31aa2f7f1e4493c655",
  "SEC_RLS_010@1.0.0":
    "sha256:a48706a4269c04bc29935661e6258920c9f64b16cee6362c1a65deb8a8d98c23",
  "SEC_RLS_017@1.0.0":
    "sha256:a7caf82af1ee1dfc29145245f14de6f2f35a92e14b06c8d41494eb9afb2601f3",
  "SEC_SECRET_001@1.0.0":
    "sha256:77904b67f83aea255f8194eb7b8892ff470d03e37afdb5f201b24d9cfffdad1c",
  "SEC_SECRET_004@1.0.0":
    "sha256:0c3c2e2830343a348ecf62d440bf8b4654a2e758a290de79931314ed990124d9",
  "SEC_SECRET_007@1.0.0":
    "sha256:9b73802e3089dcdd2b05da67bf0236ee2145396c90c6e3a9cec568c21c8645ca",
  "SEC_SECRET_008@1.0.0":
    "sha256:c6272ce352b0fe541977c4e1c56b18f0193dca70fa2c2cdfd8cea6a9ee88e168",
  "SEC_SECRET_009@1.0.0":
    "sha256:9226df142f88e93a25e1fc647ad895fe3d176e879507cf6c886ff3cc0c6a6c84",
  "SEC_SECRET_010@1.0.0":
    "sha256:69d2b764934546f4a56c1eed99a1e7c9347d55b423480e39b6523ee46c36d0c3",
  "SEC_SECRET_011@1.0.0":
    "sha256:95fc0f1647a45aebf590a9f8808c414a8f6b6de37a02c0e3b8a05d3b1fdf3868",
  "SEC_SECRET_019@1.1.0":
    "sha256:7aadef1ed5e15e03439ad0eaae9b20c54617fdf3bb9ddafa11c955c7e4800b6e",
  "SEC_STATIC_001@1.0.0":
    "sha256:09691b69471f32b4f33888b36b0a623f5bb57a6c09797c7b2442dd4245799ff2"
} as const;

/*
 * Report generation can run after a worker pinned to an older rule pack has
 * completed. Historical entries are append only. Changing an existing entry
 * would change customer explanations for the same immutable rule identity.
 */
const archivedRuleMetadata: readonly RuleMetadata[] = [
  {
    id: "SEC_SECRET_019",
    version: "1.0.0",
    category: "security",
    severity: "critical",
    defaultConfidence: "high",
    scopes: ["repository"],
    title: {
      en: "Server credential uses a public client environment prefix",
      de: "Serverzugang verwendet einen öffentlichen Client Präfix"
    },
    description: {
      en: "Server credential uses a public client environment prefix",
      de: "Serverzugang verwendet einen öffentlichen Client Präfix"
    },
    impact: {
      en: "The observed public environment assignment can cause the build tool to embed the server credential in client assets retrievable by every application visitor.",
      de: "Die beobachtete öffentliche Umgebungszuweisung kann dazu führen, dass das Build Werkzeug den Serverzugang in Client Assets einbettet, die jeder Anwendungsbesucher abrufen kann."
    },
    remediation: {
      en: "Remove the public prefix, rotate any exposed credential, and access it only behind a server authorization boundary.",
      de: "Entfernen Sie den öffentlichen Präfix, rotieren Sie offengelegte Zugänge und verwenden Sie diese nur hinter einer serverseitigen Autorisierungsgrenze."
    },
    verification: [
      {
        en: "Rescan the repository and verify that this exact rule no longer produces evidence.",
        de: "Prüfen Sie das Repository erneut und bestätigen Sie, dass diese Regel keine Evidenz mehr erzeugt."
      }
    ],
    standards: ["CWE-200", "CWE-798"],
    evidenceKinds: ["repository_env_assignment", "repository_source"]
  }
];

function ruleMetadataDigest(metadata: RuleMetadata): `sha256:${string}` {
  return `sha256:${createHash("sha256")
    .update(JSON.stringify(metadata), "utf8")
    .digest("hex")}`;
}

export function validateReportRuleMetadataCatalog(
  activeMetadata: readonly RuleMetadata[]
): void {
  const activeByIdentity = new Map<string, RuleMetadata>();
  for (const metadata of activeMetadata) {
    const identity = `${metadata.id}@${metadata.version}`;
    if (activeByIdentity.has(identity)) {
      throw new Error(`duplicate_active_report_rule_metadata:${identity}`);
    }
    activeByIdentity.set(identity, metadata);
  }

  const goldenIdentities = Object.keys(activeRuleMetadataGoldenDigests);
  if (
    activeByIdentity.size !== goldenIdentities.length ||
    goldenIdentities.some((identity) => !activeByIdentity.has(identity))
  ) {
    throw new Error("active_report_rule_metadata_golden_set_mismatch");
  }
  for (const [identity, metadata] of activeByIdentity) {
    const expected =
      activeRuleMetadataGoldenDigests[
        identity as keyof typeof activeRuleMetadataGoldenDigests
      ];
    if (!expected || ruleMetadataDigest(metadata) !== expected) {
      throw new Error(
        `active_report_rule_metadata_digest_mismatch:${identity}`
      );
    }
  }
}

validateReportRuleMetadataCatalog(allRuleMetadata);

const metadataByIdentity = new Map<string, RuleMetadata>();
for (const metadata of archivedRuleMetadata) {
  const identity = `${metadata.id}@${metadata.version}`;
  if (metadataByIdentity.has(identity)) {
    throw new Error(`duplicate_report_rule_metadata:${identity}`);
  }
  metadataByIdentity.set(identity, metadata);
}
for (const metadata of allRuleMetadata) {
  const identity = `${metadata.id}@${metadata.version}`;
  const archived = metadataByIdentity.get(identity);
  if (archived) {
    if (JSON.stringify(archived) !== JSON.stringify(metadata)) {
      throw new Error(`archived_report_rule_metadata_drift:${identity}`);
    }
    continue;
  }
  metadataByIdentity.set(identity, metadata);
}

export function resolveReportRuleMetadata(
  ruleId: string,
  ruleVersion: string
): RuleMetadata | null {
  return metadataByIdentity.get(`${ruleId}@${ruleVersion}`) ?? null;
}

export const reportRuleMetadataRegistryStatus = Object.freeze({
  active: allRuleMetadata.length,
  golden: Object.keys(activeRuleMetadataGoldenDigests).length,
  archived: archivedRuleMetadata.length,
  resolved: metadataByIdentity.size
});
