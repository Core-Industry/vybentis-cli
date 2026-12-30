import type { CategoryCoverage, Finding } from "@vybentis/contracts";
import { describe, expect, it } from "vitest";

import {
  evaluateLaunchGate,
  evaluateLaunchGateDecision
} from "../src/index.js";

const completeCoverage: readonly CategoryCoverage[] = [
  { category: "security", state: "completed" },
  { category: "seo", state: "completed" }
];

function finding(overrides: Partial<Finding>): Finding {
  return {
    id: "018f47a0-7b8b-7ae1-9f30-333333333333",
    fingerprint:
      "sha256:1111111111111111111111111111111111111111111111111111111111111111",
    scanId: "018f47a0-7b8b-7ae1-9f30-222222222222",
    projectId: "018f47a0-7b8b-7ae1-9f30-111111111111",
    ruleId: "SEC_SECRET_019",
    ruleVersion: "1.0.0",
    engine: { name: "fixture", version: "1.0.0" },
    category: "security",
    severity: "critical",
    confidence: "confirmed",
    state: "open",
    title: "Fixture finding",
    evidence: [
      {
        kind: "fixture",
        assetIdentity: "example",
        stableLocation: "example",
        observedAt: "2026-08-23T13:00:00.000Z"
      }
    ],
    remediation: { summary: "Fix it", verification: ["Rescan"] },
    standards: [],
    firstSeenAt: "2026-08-23T13:00:00.000Z",
    lastSeenAt: "2026-08-23T13:00:00.000Z",
    ...overrides
  };
}

describe("evaluateLaunchGate", () => {
  it("blocks for a confirmed critical finding regardless of coverage", () => {
    const decision = evaluateLaunchGate([finding({})], completeCoverage);

    expect(decision.gate).toBe("blocked");
    expect(decision.blockerRuleIds).toEqual(["SEC_SECRET_019"]);
  });

  it("requires review instead of blocking for an unconfirmed critical finding", () => {
    const decision = evaluateLaunchGate(
      [finding({ confidence: "high" })],
      completeCoverage
    );

    expect(decision).toMatchObject({
      gate: "review",
      blockerRuleIds: [],
      reviewRuleIds: ["SEC_SECRET_019"],
      coverageComplete: true
    });
  });

  it("requires review when evidence coverage is incomplete", () => {
    const decision = evaluateLaunchGate(
      [],
      [
        {
          category: "security",
          state: "not_tested",
          reason: "Repository access was not connected."
        }
      ]
    );

    expect(decision.gate).toBe("review");
    expect(decision.coverageComplete).toBe(false);
  });

  it("fails closed when no category coverage was supplied", () => {
    const decision = evaluateLaunchGate([], []);

    expect(decision).toMatchObject({
      gate: "review",
      coverageComplete: false,
      blockerRuleIds: [],
      reviewRuleIds: []
    });
  });

  it("returns ready or verified only for complete coverage", () => {
    expect(evaluateLaunchGate([], completeCoverage).gate).toBe("ready");
    expect(evaluateLaunchGate([], completeCoverage, true).gate).toBe(
      "verified"
    );
  });

  it("deduplicates and sorts rule IDs without blocker and review overlap", () => {
    const decision = evaluateLaunchGateDecision(
      [
        finding({ ruleId: "SEC_SECRET_019" }),
        finding({
          id: "018f47a0-7b8b-7ae1-9f30-444444444444",
          fingerprint:
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
          ruleId: "SEC_SECRET_019",
          severity: "high"
        }),
        finding({
          id: "018f47a0-7b8b-7ae1-9f30-555555555555",
          fingerprint:
            "sha256:3333333333333333333333333333333333333333333333333333333333333333",
          ruleId: "AEO_CONTENT_001",
          severity: "high"
        })
      ],
      true,
      {
        additionalReviewRuleIds: [
          "SEC_UNKNOWN_999",
          "AEO_CONTENT_001",
          "SEC_SECRET_019"
        ]
      }
    );

    expect(decision).toEqual({
      gate: "blocked",
      blockerRuleIds: ["SEC_SECRET_019"],
      reviewRuleIds: ["AEO_CONTENT_001", "SEC_UNKNOWN_999"],
      coverageComplete: true
    });
  });
});
