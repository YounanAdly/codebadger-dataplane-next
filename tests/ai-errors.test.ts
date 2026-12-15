// tests/ai-errors.test.ts — failure classification matrix + capability preflight.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  assessFinishReason,
  classifyAbortCause,
  classifyHttpFailure,
  classifyTransportFailure,
  parseGeminiQuota,
  parseRetryAfterHeader,
  sanitizeProviderErrorDetail,
} from "../src/lib/reviewer-core/ai-errors.ts";
import {
  chooseThinkingLevel,
  generationConfigFor,
  geminiThinkingLevels,
  preflightAiRequest,
  resolveAiConfig,
} from "../src/lib/reviewer-core/ai-capabilities.ts";
import { AiAttemptError, AiOperationFailed } from "../src/lib/reviewer-core/ai-errors.ts";
import { localReviewFailure } from "../src/lib/reviewer-core/provider-errors.ts";

const headers = (value?: string) => ({ get: (name: string) => (name.toLowerCase() === "retry-after" ? value ?? null : null) });

test("HTTP classification: retryable vs permanent", () => {
  for (const status of [408, 425, 500, 502, 503, 504, 529]) {
    const info = classifyHttpFailure("openai", status, "", headers());
    assert.equal(info.retryable, true, `HTTP ${status} is retryable`);
  }
  for (const status of [400, 401, 403, 404, 413, 422]) {
    const info = classifyHttpFailure("openai", status, "", headers());
    assert.equal(info.retryable, false, `HTTP ${status} is permanent`);
  }
  assert.equal(classifyHttpFailure("openai", 404, "", headers()).errorClass, "model_not_found");
  assert.equal(classifyHttpFailure("anthropic", 401, "", headers()).errorClass, "authentication");
});

test("429: Gemini zero/daily quota is permanent, per-minute throttling is retryable with its delay", () => {
  const quota = (quotaId: string, quotaValue: string, retryDelay = "55s") => JSON.stringify({ error: { code: 429, message: "Quota exceeded", details: [
    { violations: [{ quotaId, quotaValue }] }, { retryDelay },
  ] } });
  assert.equal(classifyHttpFailure("gemini", 429, quota("GenerateRequestsPerDayPerProjectPerModel-FreeTier", "20"), headers()).retryable, false);
  assert.equal(classifyHttpFailure("gemini", 429, quota("GenerateRequestsPerMinutePerProjectPerModel-FreeTier", "0"), headers()).errorClass, "quota_unallocated");
  assert.equal(classifyHttpFailure("gemini", 429, "limit: 0, model: x", headers()).retryable, false);
  const minute = classifyHttpFailure("gemini", 429, quota("GenerateContentInputTokensPerModelPerMinute-FreeTier", "250000", "55.5s"), headers());
  assert.equal(minute.retryable, true);
  assert.equal(minute.retryAfterMs, 55_500);
  // the longer of Retry-After header and RetryInfo wins
  assert.equal(classifyHttpFailure("gemini", 429, quota("GenerateRequestsPerMinutePerProjectPerModel-FreeTier", "5", "10s"), headers("25")).retryAfterMs, 25_000);
  // other providers: insufficient_quota is billing → permanent; plain 429 retryable
  assert.equal(classifyHttpFailure("openai", 429, JSON.stringify({ error: { code: "insufficient_quota" } }), headers()).retryable, false);
  assert.equal(classifyHttpFailure("openai", 429, "{}", headers("3")).retryAfterMs, 3000);
  assert.equal(parseGeminiQuota("not json").daily, false);
});

test("sanitizeProviderErrorDetail: truncates to max 500 chars", () => {
  const long = "word ".repeat(200);
  const out = sanitizeProviderErrorDetail(long, 500);
  assert.ok(out.length <= 501, `length ${out.length}`);
  assert.ok(out.endsWith("…"));
});

test("sanitizeProviderErrorDetail: redacts credentials and keys", () => {
  const body = '{"error":{"message":"bad","api_key":"SECRET123","token":"TOK456"}}';
  const out = sanitizeProviderErrorDetail(body, 500);
  assert.ok(!out.includes("SECRET123"));
  assert.ok(!out.includes("TOK456"));
  assert.ok(out.includes("[redacted]"));
});

test("sanitizeProviderErrorDetail: redacts long opaque strings", () => {
  const key = "A".repeat(40);
  const out = sanitizeProviderErrorDetail(`error: ${key}`, 500);
  assert.ok(!out.includes(key));
  assert.ok(out.includes("[redacted]"));
});

test("sanitizeProviderErrorDetail: empty input returns empty", () => {
  assert.equal(sanitizeProviderErrorDetail(""), "");
  assert.equal(sanitizeProviderErrorDetail(null as any), "");
});

test("sanitizeProviderErrorDetail: 503 detail includes sanitized snippet", () => {
  const body = '{"error":{"code":503,"message":"model overloaded","status":"UNAVAILABLE"}}';
  const info = classifyHttpFailure("gemini", 503, body, headers());
  assert.ok(info.detail.includes("model overloaded"));
  assert.ok(info.detail.length <= 600);
});

test("sanitizeProviderErrorDetail: 400 still does not embed body (existing contract)", () => {
  const info = classifyHttpFailure("gemini", 400, '{"error":{"message":"private source code and credentials"}}', headers());
  assert.ok(!JSON.stringify(info).includes("private"));
});

test("classification output never embeds the provider response body", () => {
  const info = classifyHttpFailure("gemini", 400, '{"error":{"message":"private source code and credentials"}}', headers());
  assert.ok(!JSON.stringify(info).includes("private"));
});

test("Retry-After parsing supports seconds and HTTP dates", () => {
  assert.equal(parseRetryAfterHeader("30"), 30_000);
  assert.equal(parseRetryAfterHeader(new Date(Date.now() + 10_000).toUTCString()) > 0, true);
  assert.equal(parseRetryAfterHeader(null), 0);
});

test("transport failures: timeout / network / lease loss", () => {
  const timeout = new AbortController();
  timeout.abort(new DOMException("deadline", "TimeoutError"));
  const timed = classifyTransportFailure(timeout.signal.reason, timeout.signal);
  assert.ok(typeof timed === "object" && timed.retryable && timed.outcome === "timeout");

  const lease = new AbortController();
  const reason = new Error("lost"); reason.name = "LeaseLostError";
  lease.abort(reason);
  assert.equal(classifyTransportFailure(reason, lease.signal), "lease_lost");
  assert.equal(classifyAbortCause(reason, lease.signal), "lease_lost");

  const reset = classifyTransportFailure(Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNRESET" } }));
  assert.ok(typeof reset === "object" && reset.retryable && reset.outcome === "network");
  const streamed = classifyTransportFailure(new TypeError("terminated"), undefined, { streamed: true });
  assert.ok(typeof streamed === "object" && streamed.outcome === "stream_interrupted");
});

test("finish reasons: truncated → continuation, blocked → permanent", () => {
  assert.equal(assessFinishReason("STOP").kind, "ok");
  assert.equal(assessFinishReason("MAX_TOKENS").kind, "truncated");
  assert.equal(assessFinishReason("length").kind, "truncated");
  assert.equal(assessFinishReason("SAFETY").kind, "blocked");
  assert.equal(assessFinishReason("OTHER").kind, "unusable");
});

test("thinking levels follow Google's per-model table and are always supported", () => {
  assert.deepEqual(geminiThinkingLevels("gemini-3-pro-preview"), ["LOW", "HIGH"]);
  assert.ok(!geminiThinkingLevels("gemini-4-neon")!.includes("MINIMAL" as never));
  assert.ok(!geminiThinkingLevels("gemini-3.8-flash")!.includes("MINIMAL" as never));
  assert.equal(geminiThinkingLevels("gemini-2.5-flash"), null);

  const models = ["gemini-4-hydrogen", "gemini-4-carbon", "gemini-3.8-flash", "gemini-3.6-flash", "gemini-3-pro-preview", "gemini-3.1-pro-preview", "gemini-3-flash-preview", "gemini-3.5-flash-lite", "gemini-3.99-future"];
  for (const model of models) {
    for (const phase of ["planning", "review", "integration", "title"] as const) {
      const level = chooseThinkingLevel(model, phase);
      if (level) assert.ok(geminiThinkingLevels(model)!.includes(level), `${model}/${phase} → ${level}`);
    }
  }
  assert.equal(chooseThinkingLevel("gemini-4-hydrogen", "planning"), "LOW");
  assert.equal(chooseThinkingLevel("gemini-4-hydrogen", "review"), "MEDIUM");
  assert.equal(chooseThinkingLevel("gemini-3.6-flash", "review"), "MINIMAL");
  assert.equal(chooseThinkingLevel("gemini-3-pro-preview", "planning"), "LOW");
  assert.equal(chooseThinkingLevel("gemini-2.5-pro", "review"), null);
  const config = generationConfigFor("gemini-2.5-flash", "review") as Record<string, unknown>;
  assert.equal("thinkingConfig" in config, false);
  assert.equal((generationConfigFor("gemini-3.1-pro-preview", "title") as Record<string, unknown>).responseMimeType, undefined);
});

test("preflight rejects configurations that can never succeed (zero requests)", () => {
  const base = { GEMINI_API_KEY: "k", AI_PROVIDER: "gemini", GEMINI_MODEL: "gemini-3.1-pro-preview" };
  assert.doesNotThrow(() => preflightAiRequest(resolveAiConfig(base), "review", base));
  const bad = (env: Record<string, string>, phase: "review" | "planning" = "review") => {
    const merged = { ...base, ...env };
    assert.throws(() => preflightAiRequest(resolveAiConfig(merged), phase, merged), (error: unknown) => {
      assert.ok(error instanceof AiAttemptError);
      assert.equal(error.info.retryable, false);
      assert.equal(error.info.outcome, "config");
      return true;
    });
  };
  bad({ AI_UNSUPPORTED_MODELS: "gemini-3.*" });
  bad({ GEMINI_MODEL: "gemini 3 pro" });
  bad({ GEMINI_MODEL: "gpt-4o" });
  bad({ GEMINI_API_KEY: "key with space" });
  assert.throws(() => resolveAiConfig({ AI_PROVIDER: "nonexistent", GEMINI_API_KEY: "k" }), AiAttemptError);
  assert.throws(() => resolveAiConfig({}), AiAttemptError);
  const azure = { AI_PROVIDER: "azure-openai", AZURE_OPENAI_API_KEY: "k", AZURE_OPENAI_ENDPOINT: "http://insecure.example", AZURE_OPENAI_DEPLOYMENT: "dep" };
  assert.throws(() => preflightAiRequest(resolveAiConfig(azure), "review", azure), AiAttemptError);
});

test("local-review maps temporary provider failures to 503 without leaking details", () => {
  const unavailable = new AiOperationFailed({ permanent: false, reason: "budget_exhausted", errorClass: "provider_unavailable", phase: "review", batchIndex: 1, detail: "private" });
  const response = localReviewFailure(unavailable);
  assert.equal(response.status, 503);
  assert.equal(response.body.errorCode, "AI_PROVIDER_UNAVAILABLE");
  assert.ok(!JSON.stringify(response).includes("private"));
  const permanent = localReviewFailure(new AiOperationFailed({ permanent: true, reason: "permanent_failure", errorClass: "authentication", phase: "review" }));
  assert.equal(permanent.status, 502);
});
