import { repositoryRules } from "./repository-rules.js";

/**
 * Backwards compatible named export for the canonical SEC_SECRET_019
 * metadata. The rule identity itself is defined exactly once.
 */
export const publicPrefixServerSecretRule = repositoryRules.publicServerSecret;
