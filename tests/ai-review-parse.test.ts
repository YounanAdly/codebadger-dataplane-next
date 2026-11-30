// tests/ai-review-parse.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { normalizeAiReviewShape, generationConfigFor } from "../src/lib/reviewer-core/ai-review.ts";

test("lenient shape: exact contract passes through", () => {
  const parsed = normalizeAiReviewShape({
    summary: "ok", verdict: "approve", prTitle: "fix(x): y", findings: [{ file: "a.ts", line: 1, title: "t" }],
  });
  assert.ok(parsed);
  assert.equal(parsed.verdict, "approve");
  assert.equal(parsed.findings.length, 1);
});

test("lenient shape: verdict case and aliases are normalized", () => {
  assert.equal(normalizeAiReviewShape({ summary: "", verdict: "APPROVE", findings: [] })?.verdict, "approve");
  assert.equal(normalizeAiReviewShape({ summary: "", verdict: "Changes_Requested", findings: [] })?.verdict, "request_changes");
  assert.equal(normalizeAiReviewShape({ summary: "", verdict: "REQUEST CHANGES", findings: [] })?.verdict, "request_changes");
  assert.equal(normalizeAiReviewShape({ summary: "", verdict: "blocked", findings: [] })?.verdict, "request_changes");
});

test("lenient shape: missing verdict/summary are rescued, unknown verdict defaults safely", () => {
  assert.equal(normalizeAiReviewShape({ findings: [] })?.verdict, "comment");
  assert.equal(normalizeAiReviewShape({ summary: null, verdict: "weird-value", findings: [] })?.summary, "");
  assert.equal(normalizeAiReviewShape({ summary: null, verdict: "weird-value", findings: [] })?.verdict, "comment");
});

test("lenient shape: findings object (single finding) is wrapped in an array", () => {
  const parsed = normalizeAiReviewShape({ summary: "s", verdict: "comment", findings: { file: "a.ts", line: 3, title: "t" } });
  assert.ok(parsed);
  assert.equal(Array.isArray(parsed.findings), true);
  assert.equal(parsed.findings.length, 1);
});

test("lenient shape: {review:{...}} wrapper is unwrapped one level", () => {
  const parsed = normalizeAiReviewShape({ review: { summary: "s", verdict: "approve", findings: [] } });
  assert.ok(parsed);
  assert.equal(parsed.verdict, "approve");
});

test("rejection: array root / scalar root / findings as string are rejected", () => {
  assert.equal(normalizeAiReviewShape([1, 2, 3]), null);
  assert.equal(normalizeAiReviewShape("text"), null);
  assert.equal(normalizeAiReviewShape({ summary: "s", verdict: "approve", findings: "nope" }), null);
});

test("generationConfigFor: planning gets 8192 + the lowest SUPPORTED thinking level on gemini-4 (MINIMAL is rejected by Gemini 4)", () => {
  const config = generationConfigFor("gemini-4-hydrogen", "planning") as Record<string, any>;
  assert.equal(config.maxOutputTokens, 8192);
  assert.equal(config.thinkingConfig.thinkingLevel, "LOW");
  assert.equal(config.responseMimeType, "application/json");
});

test("generationConfigFor: review phases keep the 32768 budget + MEDIUM on gemini-4", () => {
  const config = generationConfigFor("gemini-4-hydrogen", "review") as Record<string, any>;
  assert.equal(config.maxOutputTokens, 32768);
  assert.equal(config.thinkingConfig.thinkingLevel, "MEDIUM");
});
