import { describe, expect, it } from "vitest";

import { normalizePublicScanEntryUrl } from "../src/index.js";

function errorCode(input: string): unknown {
  try {
    normalizePublicScanEntryUrl(input);
  } catch (error) {
    return (error as { code?: unknown }).code;
  }
  return undefined;
}

describe("normalizePublicScanEntryUrl", () => {
  it("normalizes a public HTTPS target", () => {
    expect(
      normalizePublicScanEntryUrl(
        " https://EXAMPLE.com/product#details "
      ).toString()
    ).toBe("https://example.com/product");
  });

  it("rejects non web protocols and embedded credentials", () => {
    expect(errorCode("file:///etc/passwd")).toBe("target_protocol_not_allowed");
    expect(errorCode("https://user:pass@example.com")).toBe(
      "target_credentials_not_allowed"
    );
  });

  it("rejects non standard ports", () => {
    expect(errorCode("https://example.com:8443")).toBe(
      "target_port_not_allowed"
    );
  });

  it.each([
    `https://example.com/launch?webhook=whsec_${"A".repeat(40)}`,
    "https://example.com/launch?token=opaque-credential-value",
    "https://example.com/launch?locale=en"
  ])("rejects a report target with query data: %s", (url) => {
    expect(errorCode(url)).toBe("target_query_not_allowed");
  });

  it.each([
    `https://example.com/launch/whsec_${"A".repeat(40)}`,
    `https://example.com/launch/opaque_${"Z".repeat(36)}`
  ])("rejects a credential-like report target path: %s", (url) => {
    expect(errorCode(url)).toBe("target_path_secret_not_allowed");
  });
});
