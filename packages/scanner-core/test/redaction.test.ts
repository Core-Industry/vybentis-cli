import { describe, expect, it } from "vitest";

import {
  redactPotentialSecrets,
  sanitizePublicEvidenceText,
  sanitizePublicEvidenceUrl
} from "../src/index.js";

describe("central finding redaction", () => {
  it.each([
    ["SendGrid", `SG.${"A".repeat(22)}.${"B".repeat(43)}`],
    ["Slack bot", `xoxb-${"1".repeat(12)}-${"2".repeat(12)}-${"A".repeat(24)}`],
    ["npm", `npm_${"A".repeat(36)}`],
    ["Google AI", `AIza${"A".repeat(35)}`],
    ["Resend", `re_${"A".repeat(32)}`],
    ["Stripe webhook", `whsec_${"A".repeat(40)}`],
    ["GitLab", `glpat-${"A".repeat(24)}`],
    ["GitLab OAuth", `gloas-${"a".repeat(64)}`],
    ["OpenSEO", `oseo_${"A".repeat(64)}`],
    ["Hugging Face", `hf_${"A".repeat(34)}`],
    ["PyPI", `pypi-${"A".repeat(52)}`],
    ["Shopify", `shpat_${"a".repeat(32)}`],
    ["Twilio", `SK${"a".repeat(32)}`],
    ["Mailgun", `key-${"A".repeat(32)}`],
    [
      "Slack webhook",
      `https://hooks.slack.com/services/T${"A".repeat(10)}/B${"B".repeat(10)}/${"C".repeat(24)}`
    ],
    [
      "Discord webhook",
      `https://discord.com/api/webhooks/${"1".repeat(18)}/${"A".repeat(40)}`
    ]
  ])("redacts a synthetically valid %s token", (_provider, secret) => {
    const redacted = redactPotentialSecrets(`observed credential ${secret}`);

    expect(redacted).toBe("observed credential [redacted]");
    expect(redacted).not.toContain(secret);
  });

  it("does not treat short provider-like labels as credentials", () => {
    expect(redactPotentialSecrets("providers re_mail and npm_package")).toBe(
      "providers re_mail and npm_package"
    );
  });

  it("fails closed for provider and unknown opaque credentials in URL paths", () => {
    const webhookSecret = `whsec_${"A".repeat(40)}`;
    const opaqueCredential = `opaque_${"Z".repeat(36)}`;
    const sanitized = sanitizePublicEvidenceUrl(
      `https://user:${webhookSecret}@frontend.example/assets/${webhookSecret}.js.map/${opaqueCredential}?token=${webhookSecret}#private`
    );

    expect(sanitized).toBe("https://frontend.example/assets/redacted/redacted");
    expect(sanitized).not.toContain(webhookSecret);
    expect(sanitized).not.toContain(opaqueCredential);
    expect(sanitized).not.toContain("?");
    expect(sanitized).not.toContain("#");
  });

  it("sanitizes signed URLs wherever an adapter embeds them in evidence text", () => {
    const signature = "a".repeat(64);
    const value = `resource:script:https://example.com/account?X-Amz-Signature=${signature}&X-Amz-Credential=opaque`;

    const sanitized = sanitizePublicEvidenceText(value);

    expect(sanitized).toBe("resource:script:https://example.com/account");
    expect(sanitized).not.toContain(signature);
    expect(sanitized).not.toContain("X-Amz-Credential");
  });
});
