import { readFile } from "node:fs/promises";

import { describe, expect, it } from "vitest";

import { cliConfigSchema } from "../src/index.js";

describe("CLI configuration", () => {
  it("normalizes the declared report target and accepts deterministic rule filters", () => {
    const config = cliConfigSchema.parse({
      version: 1,
      targets: { url: " https://EXAMPLE.com/product#details " },
      include_rules: ["SEC_SECRET_019", "DEP_VULN_001"],
      exclude_rules: ["SEC_STATIC_001"],
      policy: {
        fail_on: "high",
        require_categories: ["security", "code_quality"]
      }
    });

    expect(config.targets?.url).toBe("https://example.com/product");
    expect(config.include_rules).toEqual(["SEC_SECRET_019", "DEP_VULN_001"]);
    expect(config.exclude_rules).toEqual(["SEC_STATIC_001"]);
  });

  it.each([
    "file:///tmp/repository",
    "https://user:password@example.com",
    "https://example.com:8443",
    "https://example.com/launch?token=opaque-credential-value"
  ])(
    "rejects a target URL that local reports must not claim as allowed: %s",
    (url) => {
      expect(() =>
        cliConfigSchema.parse({ version: 1, targets: { url } })
      ).toThrow();
    }
  );

  it("rejects duplicate or noncanonical policy selectors", () => {
    expect(() =>
      cliConfigSchema.parse({
        version: 1,
        include_rules: ["SEC_SECRET_019", "SEC_SECRET_019"]
      })
    ).toThrow();
    expect(() =>
      cliConfigSchema.parse({ version: 1, include_rules: ["secret-rule"] })
    ).toThrow();
    expect(() =>
      cliConfigSchema.parse({
        version: 1,
        policy: { require_categories: ["security", "security"] }
      })
    ).toThrow();
  });

  it("keeps the formal configuration schema synchronized with runtime fields", async () => {
    const schema = JSON.parse(
      await readFile(
        new URL("../../specs/vybentis-config.schema.json", import.meta.url),
        "utf8"
      )
    ) as {
      properties: Record<
        string,
        {
          default?: unknown;
          type?: string;
          uniqueItems?: boolean;
          properties?: Record<string, { default?: unknown; pattern?: string }>;
        }
      >;
    };

    expect(schema.properties.include_rules).toMatchObject({
      type: "array",
      uniqueItems: true
    });
    expect(schema.properties.exclude_rules).toMatchObject({
      type: "array",
      uniqueItems: true
    });
    const targetPattern = schema.properties.targets?.properties?.url?.pattern;
    expect(targetPattern).toBeDefined();
    const formalTarget = new RegExp(targetPattern ?? "");
    expect(formalTarget.test("https://example.com/product")).toBe(true);
    expect(formalTarget.test("file:///tmp/repository")).toBe(false);
    expect(formalTarget.test("https://user:password@example.com")).toBe(false);
    expect(formalTarget.test("https://example.com:8443")).toBe(false);
    expect(formalTarget.test("https://example.com/launch?token=secret")).toBe(
      false
    );
    expect(
      schema.properties.policy?.properties?.require_categories
    ).toMatchObject({
      default: []
    });
  });
});
