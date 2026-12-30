import { describe, expect, it } from "vitest";

import {
  allRuleMetadata,
  buildRuleCatalog,
  publicPrefixServerSecretRule,
  repositoryRules
} from "../src/index.js";

const LOCAL_RULE_IDENTITIES = [
  "DEP_VULN_001@1.0.0",
  "PAY_PRICE_001@1.0.0",
  "PAY_WEBHOOK_001@1.0.0",
  "REL_AICOST_001@1.0.0",
  "SEC_FIREBASE_001@1.0.0",
  "SEC_RLS_003@1.0.0",
  "SEC_RLS_004@1.0.0",
  "SEC_RLS_010@1.0.0",
  "SEC_RLS_017@1.0.0",
  "SEC_SECRET_001@1.0.0",
  "SEC_SECRET_004@1.0.0",
  "SEC_SECRET_007@1.0.0",
  "SEC_SECRET_008@1.0.0",
  "SEC_SECRET_009@1.0.0",
  "SEC_SECRET_010@1.0.0",
  "SEC_SECRET_011@1.0.0",
  "SEC_SECRET_019@1.0.0",
  "SEC_STATIC_001@1.0.0"
] as const;

describe("rule catalog identities", () => {
  it("publishes one canonical SEC_SECRET_019 metadata object", () => {
    expect(publicPrefixServerSecretRule).toBe(
      repositoryRules.publicServerSecret
    );
    expect(allRuleMetadata.filter(({ id }) => id === "SEC_SECRET_019")).toEqual(
      [repositoryRules.publicServerSecret]
    );
    expect(repositoryRules.publicServerSecret).toMatchObject({
      version: "1.0.0",
      severity: "critical",
      defaultConfidence: "high"
    });
  });

  it("fails hard for a duplicate rule ID and version", () => {
    expect(() =>
      buildRuleCatalog([
        repositoryRules.publicServerSecret,
        repositoryRules.publicServerSecret
      ])
    ).toThrow("duplicate_rule_identity:SEC_SECRET_019@1.0.0");
  });

  it("contains exactly the rules that a local scan can report", () => {
    expect(
      allRuleMetadata.map(({ id, version }) => `${id}@${version}`)
    ).toEqual(LOCAL_RULE_IDENTITIES);
  });

  it("requires a nonblank bilingual impact for every active rule", () => {
    expect(allRuleMetadata).toHaveLength(LOCAL_RULE_IDENTITIES.length);

    for (const rule of allRuleMetadata) {
      expect(rule.impact.en.trim(), `${rule.id} English impact`).not.toBe("");
      expect(rule.impact.de.trim(), `${rule.id} German impact`).not.toBe("");
    }

    expect(() =>
      buildRuleCatalog([
        {
          ...repositoryRules.publicServerSecret,
          impact: undefined
        } as never
      ])
    ).toThrow(/impact/);
  });
});
