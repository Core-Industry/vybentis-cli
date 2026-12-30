import { describe, expect, it } from "vitest";

import { readinessScoresSchema } from "../src/index.js";

const completeScores = {
  policy_version: "2.0.0",
  status: "complete",
  overall: 88,
  eligible_weight: 50,
  applicable_weight: 50,
  categories: [
    {
      category: "security",
      coverage: "completed",
      weight: 35,
      score: 85
    },
    {
      category: "seo",
      coverage: "completed",
      weight: 15,
      score: 95
    }
  ]
} as const;

describe("readiness score contracts", () => {
  it("accepts a coherent complete deterministic assessment", () => {
    expect(readinessScoresSchema.parse(completeScores).overall).toBe(88);
  });

  it("requires partial assessments to hide the overall score", () => {
    expect(
      readinessScoresSchema.safeParse({
        ...completeScores,
        status: "partial",
        overall: 88
      }).success
    ).toBe(false);
    expect(
      readinessScoresSchema.safeParse({
        ...completeScores,
        status: "partial",
        overall: null,
        eligible_weight: 35,
        categories: [
          completeScores.categories[0],
          {
            ...completeScores.categories[1],
            coverage: "incomplete",
            score: null
          }
        ]
      }).success
    ).toBe(true);
  });

  it("rejects duplicate categories and incorrect weight totals", () => {
    expect(
      readinessScoresSchema.safeParse({
        ...completeScores,
        eligible_weight: 85,
        applicable_weight: 85,
        categories: [
          completeScores.categories[0],
          completeScores.categories[0],
          completeScores.categories[1]
        ]
      }).success
    ).toBe(false);
  });

  it("rejects policy labels that do not select the implemented formula", () => {
    expect(
      readinessScoresSchema.safeParse({
        ...completeScores,
        policy_version: "9.9.9"
      }).success
    ).toBe(false);
  });
});
