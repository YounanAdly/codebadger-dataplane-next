import assert from "node:assert/strict";
import { test } from "node:test";
import { FINGERPRINT_REGEX, SUMMARY_MARKER, hasBotFooter, isSummaryComment, reviewMetrics } from "../src/lib/branding.ts";

test("summary comments are recognised before and after the rebrand", () => {
  assert.equal(SUMMARY_MARKER, "<!-- codrevia-ai-review-summary -->");
  assert.ok(isSummaryComment(`${SUMMARY_MARKER}\nbody`));
  assert.ok(isSummaryComment("<!-- codebadger-ai-review-summary -->\nbody"));
  assert.ok(isSummaryComment("<!-- marafiq-ai-review-summary -->\nbody"));
  assert.ok(!isSummaryComment("an ordinary comment"));
});

test("fingerprints and footers from both brands are recognised", () => {
  assert.equal(FINGERPRINT_REGEX.exec("<!-- codrevia-ai-review-fp:abc123 -->")?.[1], "abc123");
  assert.equal(FINGERPRINT_REGEX.exec("<!-- codebadger-ai-review-fp:abc123 -->")?.[1], "abc123");
  assert.ok(hasBotFooter("_AI reviewer — Codrevia AI Review_"));
  assert.ok(hasBotFooter("_AI reviewer — CodeBadger AI Review_"));
  assert.ok(hasBotFooter("<sub>Codrevia Reviewer — Codrevia</sub>"));
  assert.ok(hasBotFooter("<sub>CodeBadger Reviewer — CodeBadger</sub>"));
  assert.ok(!hasBotFooter("a human wrote this"));
});

test("a quoted verdict or repeated badge in the narrative cannot change overall report totals", () => {
  const summary = `${SUMMARY_MARKER}\n💬 **Comment** — review notes\n**Findings**: ⚠️ 2 high · 🔵 1 low\n\nApprove or Changes required? 🛑 9 critical`;
  const metrics = reviewMetrics(summary);
  assert.equal(metrics.verdict, "comment");
  assert.equal(metrics.findings, 3);
  assert.equal(metrics.severityCounts.critical, 0);
  assert.equal(reviewMetrics("").findings, null);
  assert.equal(reviewMetrics("✅ **Approve** — no blocking issues.\n**Findings**: ✨ No findings.").findings, 0);
});
