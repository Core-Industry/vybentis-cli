import { ruleMetadataSchema, type RuleMetadata } from "@vybentis/contracts";

import { repositoryRules } from "./repository-rules.js";

export function buildRuleCatalog(
  rules: readonly RuleMetadata[]
): readonly RuleMetadata[] {
  const identities = new Set<string>();
  const ids = new Set<string>();
  for (const rule of rules) {
    ruleMetadataSchema.parse(rule);
    const identity = `${rule.id}@${rule.version}`;
    if (identities.has(identity)) {
      throw new Error(`duplicate_rule_identity:${identity}`);
    }
    if (ids.has(rule.id)) {
      throw new Error(`multiple_active_rule_versions:${rule.id}`);
    }
    identities.add(identity);
    ids.add(rule.id);
  }
  return [...rules].sort((left, right) => left.id.localeCompare(right.id));
}

export const allRuleMetadata: readonly RuleMetadata[] = buildRuleCatalog(
  Object.values(repositoryRules)
);

export function findRuleMetadata(ruleId: string): RuleMetadata | null {
  return allRuleMetadata.find((rule) => rule.id === ruleId) ?? null;
}
