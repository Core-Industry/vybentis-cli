import { sanitizePublicEvidenceUrl } from "./redaction.js";

class TargetValidationError extends Error {
  constructor(
    readonly code:
      | "target_invalid_url"
      | "target_protocol_not_allowed"
      | "target_credentials_not_allowed"
      | "target_query_not_allowed"
      | "target_path_secret_not_allowed"
      | "target_port_not_allowed"
  ) {
    super(code);
    this.name = "TargetValidationError";
  }
}

function normalizePublicUrl(input: string): URL {
  let target: URL;
  try {
    target = new URL(input.trim());
  } catch {
    throw new TargetValidationError("target_invalid_url");
  }

  if (target.protocol !== "https:" && target.protocol !== "http:") {
    throw new TargetValidationError("target_protocol_not_allowed");
  }
  if (target.username || target.password) {
    throw new TargetValidationError("target_credentials_not_allowed");
  }
  if (
    target.port &&
    !(
      (target.protocol === "https:" && target.port === "443") ||
      (target.protocol === "http:" && target.port === "80")
    )
  ) {
    throw new TargetValidationError("target_port_not_allowed");
  }

  target.hash = "";
  target.hostname = target.hostname.toLowerCase();
  return target;
}

/**
 * Normalizes the report target from the project configuration. Signed URLs and
 * API credentials commonly live in query parameters or path segments, so both
 * are rejected before the target can reach a report. The target is recorded
 * only and never fetched.
 */
export function normalizePublicScanEntryUrl(input: string): URL {
  const target = normalizePublicUrl(input);
  if (target.search) {
    throw new TargetValidationError("target_query_not_allowed");
  }
  const safeDisplayTarget = new URL(
    sanitizePublicEvidenceUrl(target.toString())
  );
  if (safeDisplayTarget.pathname !== target.pathname) {
    throw new TargetValidationError("target_path_secret_not_allowed");
  }
  return target;
}
