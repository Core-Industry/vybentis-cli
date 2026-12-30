const secretValuePatterns = [
  {
    provider: "private_key",
    pattern:
      /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|$)/gi
  },
  {
    provider: "stripe",
    pattern:
      /\b(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{16,})\b/g
  },
  {
    provider: "github",
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g
  },
  {
    provider: "openai",
    pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g
  },
  { provider: "aws", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  {
    provider: "sendgrid",
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g
  },
  {
    provider: "slack",
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g
  },
  { provider: "npm", pattern: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { provider: "google_ai", pattern: /\bAIza[A-Za-z0-9_-]{35}\b/g },
  { provider: "resend", pattern: /\bre_[A-Za-z0-9]{24,}\b/g },
  {
    provider: "gitlab",
    pattern: /\b(?:glpat-[A-Za-z0-9_-]{20,}|gloas-[A-Fa-f0-9]{64})\b/g
  },
  {
    provider: "openseo",
    pattern: /\boseo_[A-Za-z0-9]{40,}\b/g
  },
  {
    provider: "hugging_face",
    pattern: /\bhf_[A-Za-z0-9]{20,}\b/g
  },
  {
    provider: "pypi",
    pattern: /\bpypi-[A-Za-z0-9_-]{50,}\b/g
  },
  {
    provider: "shopify",
    pattern: /\bshp(?:at|ca|ss)_[A-Fa-f0-9]{32}\b/g
  },
  { provider: "twilio", pattern: /\bSK[A-Fa-f0-9]{32}\b/g },
  { provider: "mailgun", pattern: /\bkey-[A-Za-z0-9]{32}\b/g },
  {
    provider: "slack_webhook",
    pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/gi
  },
  {
    provider: "discord_webhook",
    pattern:
      /https:\/\/(?:discord(?:app)?\.com)\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,}/gi
  },
  {
    provider: "jwt",
    pattern:
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\b/g
  }
] as const;

const sensitiveAssignment =
  /\b((?:[A-Z0-9_-]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|SERVICE_ROLE|SIGNING_KEY|API_KEY)[A-Z0-9_-]*|(?:secret|token|password|passwd|privateKey|serviceRole|signingKey|apiKey))\s*[:=]\s*["']?)(?!\[redacted\])([^\s"',;}\]]{4,})/gi;

/**
 * Last-line defense applied to every normalized finding string. Adapters and
 * dedicated secret scanners still perform the primary detection. This scrubber
 * prevents a credential on the same source line as an unrelated rule from
 * leaking into persisted evidence or any report derived from it.
 */
export function redactPotentialSecrets(value: string): string {
  let redacted = value;
  for (const { pattern } of secretValuePatterns) {
    redacted = redacted.replace(pattern, "[redacted]");
  }
  redacted = redacted.replace(sensitiveAssignment, "$1[redacted]");
  redacted = redacted.replace(
    /\b(authorization\s*[:=]\s*["']?(?:bearer|basic)\s+)[^\s"',;}\]]+/gi,
    "$1[redacted]"
  );
  redacted = redacted.replace(
    /\b([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)[^@\s/]+(@)/gi,
    "$1[redacted]$2"
  );
  return redacted;
}

const opaquePathFragment = /[A-Za-z0-9_-]{24,}/;
const uuidPathSegment =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[1-8a-f][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;

function sanitizeEvidencePathSegment(segment: string): string {
  let decoded: string;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    return "redacted";
  }

  const centrallyRedacted = redactPotentialSecrets(decoded);
  if (
    centrallyRedacted !== decoded ||
    decoded.includes("@") ||
    /^\d{6,}$/.test(decoded) ||
    uuidPathSegment.test(decoded) ||
    opaquePathFragment.test(decoded) ||
    decoded.length > 100
  ) {
    return "redacted";
  }
  return decoded;
}

/**
 * Produces a persistence-safe public URL for findings, reports and browser
 * inventory. Credentials, query values and fragments are always discarded.
 * Path segments fail closed when they resemble identifiers or opaque
 * credentials, including unknown provider formats embedded in filenames.
 */
export function sanitizePublicEvidenceUrl(
  value: string,
  base?: string
): string {
  let url: URL;
  try {
    url = base ? new URL(value, base) : new URL(value);
  } catch {
    throw new Error("invalid_public_evidence_url");
  }
  if (
    (url.protocol !== "http:" && url.protocol !== "https:") ||
    !url.hostname
  ) {
    throw new Error("invalid_public_evidence_url");
  }

  url.username = "";
  url.password = "";
  url.search = "";
  url.hash = "";
  url.pathname = url.pathname
    .split("/")
    .map(sanitizeEvidencePathSegment)
    .join("/");
  return url.toString();
}

const embeddedPublicUrl = /https?:\/\/[^\s"'<>]+/gi;

/**
 * Sanitizes every public URL embedded in a persisted finding field. This is
 * the final adapter-independent boundary for locations and stable anchors.
 */
export function sanitizePublicEvidenceText(value: string): string {
  const redacted = redactPotentialSecrets(value);
  return redacted.replace(embeddedPublicUrl, (candidate) => {
    try {
      return sanitizePublicEvidenceUrl(candidate);
    } catch {
      return "[redacted-url]";
    }
  });
}
