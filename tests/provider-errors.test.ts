// tests/provider-errors.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { allProvidersFailed, localReviewFailure } from "../src/lib/reviewer-core/provider-errors.ts";
import { classifyHttpFailure } from "../src/lib/reviewer-core/ai-errors.ts";

test("a classified high-demand failure produces a safe, retryable local-review error", () => {
  const privateDetail = "private-provider-response-with-source-code";
  const info = classifyHttpFailure("gemini", 503, JSON.stringify({ error: { code: 503, message: privateDetail } }), { get: () => null });
  assert.equal(info.retryable, true);
  const combined = allProvidersFailed([{ provider: "gemini", message: info.detail ?? info.errorClass, status: 503 }]);
  const response = localReviewFailure(combined);
  assert.equal(response.status, 503);
  assert.equal(response.body.errorCode, "AI_PROVIDER_UNAVAILABLE");
  assert.match(response.body.error, /high demand.*again/);
  assert.ok(!JSON.stringify(response).includes(privateDetail));
});

test("mixed provider failures and unexpected errors keep private details out of local-review responses", () => {
  const mixed = allProvidersFailed([
    { provider: "gemini", message: "private high-demand detail", status: 503 },
    { provider: "openai", message: "private authentication detail", status: 401 },
  ]);
  for (const error of [mixed, new Error("private source and provider credentials")]) {
    const response = localReviewFailure(error);
    assert.equal(response.status, 502);
    assert.equal(response.body.errorCode, "AI_REVIEW_FAILED");
    assert.ok(!JSON.stringify(response).includes("private"));
  }
});
