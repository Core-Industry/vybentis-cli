import { describe, expect, it } from "vitest";

import {
  findRuleMetadata,
  publicPrefixServerSecretRule,
  repositoryRules
} from "../src/index.js";

describe("SEC_SECRET_019 metadata", () => {
  it("is a versioned repository blocker with bilingual guidance", () => {
    expect(publicPrefixServerSecretRule.id).toBe("SEC_SECRET_019");
    expect(publicPrefixServerSecretRule.severity).toBe("critical");
    expect(publicPrefixServerSecretRule.defaultConfidence).toBe("high");
    expect(publicPrefixServerSecretRule.scopes).toEqual(["repository"]);
    expect(publicPrefixServerSecretRule.title.en).toBeTruthy();
    expect(publicPrefixServerSecretRule.title.de).toBeTruthy();
    expect(publicPrefixServerSecretRule).toBe(
      repositoryRules.publicServerSecret
    );
    expect(findRuleMetadata("SEC_SECRET_019")).toBe(
      publicPrefixServerSecretRule
    );
  });
});
