// tests/ai-operation.test.ts
// Durable AI executor: ONE provider attempt per call, 6 attempts per logical
// operation (scheduled by the control plane, simulated here by FakeAiLedger),
// response saved before parsing, contextual continuation, classified failures.
// All provider traffic is mocked — no real AI request is ever made.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { runAiOperation, type AiExecutionContext } from "../src/lib/reviewer-core/ai-operation.ts";
import { AiDeadlineError, AiOperationDeferred, AiOperationFailed } from "../src/lib/reviewer-core/ai-errors.ts";
import { LeaseLostError } from "../src/lib/reviewer-core/review-checkpoints.ts";
import { mergeReviewContinuation, salvagePartialReviewJson } from "../src/lib/reviewer-core/partial-json.ts";
import { FakeAiLedger, MAX_ATTEMPTS } from "./helpers/fake-ai-ledger.ts";

const SECRET_KEY = "AIza-test-secret-key-do-not-log";
const ENV = {
  GEMINI_API_KEY: SECRET_KEY,
  AI_PROVIDER: "gemini",
  GEMINI_MODEL: "gemini-3.1-pro-preview",
  AI_STREAM_PERSIST_MIN_BYTES: "256",
  AI_STREAM_PERSIST_MAX_DELAY_MS: "200",
};

let savedEnv: Record<string, string | undefined> = {};
beforeEach(() => {
  savedEnv = { GEMINI_API_KEY: process.env.GEMINI_API_KEY, OPENAI_API_KEY: process.env.OPENAI_API_KEY };
  process.env.GEMINI_API_KEY = SECRET_KEY;
});
afterEach(() => {
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

const geminiChunk = (text: string, finishReason?: string, usage = false) => ({
  candidates: [{ content: { parts: [{ text }] }, ...(finishReason ? { finishReason } : {}) }],
  ...(usage ? { usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 20, thoughtsTokenCount: 5, totalTokenCount: 35 } } : {}),
});

function sse(events: unknown[], options: { failAfter?: number } = {}): Response {
  const encoder = new TextEncoder();
  let index = 0;
  const stream = new ReadableStream({
    pull(controller) {
      if (options.failAfter !== undefined && index >= options.failAfter) {
        controller.error(new TypeError("terminated"));
        return;
      }
      if (index >= events.length) { controller.close(); return; }
      controller.enqueue(encoder.encode(`data: ${JSON.stringify(events[index++])}\r\n\r\n`));
    },
  });
  return new Response(stream, { status: 200, headers: { "content-type": "text/event-stream" } });
}

const reviewJson = (titles: string[]) => JSON.stringify({
  summary: "summary",
  verdict: "comment",
  findings: titles.map((title, index) => ({ file: "src/a.ts", line: index + 1, title, severity: "low", explanation: "x".repeat(120) })),
});

function parseReview(text: string): { findings: Array<{ title: string }>; summary: string } {
  const value = JSON.parse(text);
  if (!Array.isArray(value.findings)) throw new Error("no findings");
  return value;
}

function makeCtx(ledger: FakeAiLedger, fetchImpl: typeof fetch, extra: Partial<AiExecutionContext> = {}): AiExecutionContext {
  return {
    store: ledger,
    identity: { repositoryId: "repo", prNumber: 7, revisionFingerprint: "fp", configHash: "cfg" },
    fetchImpl,
    now: () => ledger.now,
    env: ENV,
    ...extra,
  };
}

const reviewSpec = (overrides: Record<string, unknown> = {}) => ({
  phase: "review" as const,
  batchIndex: 1,
  system: "sys",
  user: "user prompt",
  parse: parseReview,
  continuation: undefined as any,
  ...overrides,
});

test("success: chunks persisted in order, COMPLETE response saved before parsing, one request", async () => {
  const ledger = new FakeAiLedger();
  const body = reviewJson(["one", "two", "three"]);
  const parts = [body.slice(0, 200), body.slice(200, 420), body.slice(420)];
  let requests = 0;
  const fetchImpl = (async (url: string, init: RequestInit) => {
    requests++;
    assert.match(String(url), /:streamGenerateContent\?alt=sse$/);
    assert.ok(!String(url).includes(SECRET_KEY), "API key must never be placed in the URL");
    assert.equal((init.headers as Record<string, string>)["x-goog-api-key"], SECRET_KEY);
    return sse([geminiChunk(parts[0]), geminiChunk(parts[1]), geminiChunk(parts[2], "STOP", true)]);
  }) as typeof fetch;

  let callsAtParse = -1;
  const result = await runAiOperation(makeCtx(ledger, fetchImpl), reviewSpec({
    parse: (text: string) => { callsAtParse = ledger.calls.filter((c) => c.kind === "complete").length; return parseReview(text); },
  }));
  assert.equal(requests, 1);
  assert.equal(result.value.findings.length, 3);
  assert.equal(callsAtParse, 1, "complete must be persisted before the response is parsed");
  const kinds = ledger.calls.map((c) => c.kind);
  assert.equal(kinds[0], "begin");
  assert.equal(kinds.at(-1), "complete");
  assert.ok(kinds.includes("chunks"), "streamed partial output is persisted");
  assert.equal(result.source, "new_response");
});

test("retryable failures: exactly 6 requests per cycle across cron ticks, then final", async () => {
  const ledger = new FakeAiLedger();
  let requests = 0;
  const fetchImpl = (async () => { requests++; return new Response("{}", { status: 503 }); }) as typeof fetch;
  const ctx = makeCtx(ledger, fetchImpl);

  const outcomes: string[] = [];
  for (let tick = 0; tick < 10; tick++) {
    try {
      await runAiOperation(ctx, reviewSpec());
      outcomes.push("ok");
    } catch (error) {
      if (error instanceof AiOperationDeferred) { outcomes.push("deferred"); ledger.advance(16 * 60_000); }
      else if (error instanceof AiOperationFailed) { outcomes.push(`failed:${error.reason}`); }
      else throw error;
    }
  }
  assert.equal(requests, MAX_ATTEMPTS, "1 initial attempt + 5 retries, never more");
  assert.deepEqual(outcomes.slice(0, 6), ["deferred", "deferred", "deferred", "deferred", "deferred", "failed:budget_exhausted"]);
  assert.ok(outcomes.slice(6).every((o) => o === "failed:budget_exhausted"), "after exhaustion no request is ever made");
});

test("an early cron tick (before nextRetryAt) makes ZERO requests", async () => {
  const ledger = new FakeAiLedger();
  let requests = 0;
  const fetchImpl = (async () => { requests++; return new Response("{}", { status: 503 }); }) as typeof fetch;
  const ctx = makeCtx(ledger, fetchImpl);
  await assert.rejects(runAiOperation(ctx, reviewSpec()), AiOperationDeferred);
  ledger.advance(5_000);
  await assert.rejects(runAiOperation(ctx, reviewSpec()), (error: unknown) => error instanceof AiOperationDeferred);
  assert.equal(requests, 1);
});

for (const status of [400, 401, 403, 404]) {
  test(`permanent HTTP ${status}: exactly one request, never retried`, async () => {
    const ledger = new FakeAiLedger();
    let requests = 0;
    const fetchImpl = (async () => { requests++; return new Response('{"error":{"message":"private-provider-detail"}}', { status }); }) as typeof fetch;
    const ctx = makeCtx(ledger, fetchImpl);
    await assert.rejects(runAiOperation(ctx, reviewSpec()), (error: unknown) => {
      assert.ok(error instanceof AiOperationFailed);
      assert.equal(error.permanent, true);
      assert.ok(!error.message.includes("private-provider-detail"));
      return true;
    });
    ledger.advance(3_600_000);
    await assert.rejects(runAiOperation(ctx, reviewSpec()), AiOperationFailed);
    assert.equal(requests, 1);
  });
}

test("daily quota 429 is permanent; per-minute 429 honors Retry-After", async () => {
  const daily = new FakeAiLedger();
  let calls = 0;
  const dailyFetch = (async () => { calls++; return Response.json({ error: { code: 429, message: "quota", details: [{ violations: [{ quotaId: "GenerateRequestsPerDayPerProjectPerModel-FreeTier", quotaValue: "20" }] }] } }, { status: 429 }); }) as typeof fetch;
  await assert.rejects(runAiOperation(makeCtx(daily, dailyFetch), reviewSpec()), (e: unknown) => e instanceof AiOperationFailed && e.permanent);
  assert.equal(calls, 1);

  const minute = new FakeAiLedger();
  const minuteFetch = (async () => new Response("{}", { status: 429, headers: { "retry-after": "120" } })) as typeof fetch;
  await assert.rejects(runAiOperation(makeCtx(minute, minuteFetch), reviewSpec()), (error: unknown) => {
    assert.ok(error instanceof AiOperationDeferred);
    assert.ok(Date.parse(error.nextRetryAt) >= minute.now + 120_000, "never earlier than Retry-After");
    return true;
  });
});

test("unsupported model / invalid config: ZERO provider requests, permanent", async () => {
  for (const env of [
    { ...ENV, AI_UNSUPPORTED_MODELS: "gemini-3.1-pro-preview" },
    { ...ENV, GEMINI_MODEL: "not a model id" },
    { ...ENV, GEMINI_MODEL: "claude-3" },
    { ...ENV, GEMINI_API_KEY: `${SECRET_KEY}\n` },
  ]) {
    const ledger = new FakeAiLedger();
    let requests = 0;
    const fetchImpl = (async () => { requests++; return sse([]); }) as typeof fetch;
    await assert.rejects(runAiOperation(makeCtx(ledger, fetchImpl, { env }), reviewSpec()), (e: unknown) => e instanceof AiOperationFailed && e.permanent);
    assert.equal(requests, 0);
  }
  // no provider at all
  const ledger = new FakeAiLedger();
  await assert.rejects(runAiOperation(makeCtx(ledger, (async () => { throw new Error("must not be called"); }) as typeof fetch, { env: {} }), reviewSpec()), AiOperationFailed);
});

test("checkpoint-write failure: the saved response is reused with ZERO new requests", async () => {
  const ledger = new FakeAiLedger();
  let requests = 0;
  const fetchImpl = (async () => { requests++; return sse([geminiChunk(reviewJson(["kept"]), "STOP")]); }) as typeof fetch;
  const ctx = makeCtx(ledger, fetchImpl);
  const first = await runAiOperation(ctx, reviewSpec());
  assert.equal(requests, 1);
  // The caller's checkpoint write failed → the attempt was never checkpointed.
  const second = await runAiOperation(ctx, reviewSpec());
  assert.equal(requests, 1, "no second provider request");
  assert.equal(second.source, "saved_response");
  assert.equal(second.attemptId, first.attemptId);
  assert.equal(second.value.findings[0].title, "kept");
});

test("unusable output is a retryable failure; the bad response is not reused", async () => {
  const ledger = new FakeAiLedger();
  let requests = 0;
  const fetchImpl = (async () => { requests++; return sse([geminiChunk(requests === 1 ? "not json at all" : reviewJson(["ok"]), "STOP")]); }) as typeof fetch;
  const ctx = makeCtx(ledger, fetchImpl);
  await assert.rejects(runAiOperation(ctx, reviewSpec()), AiOperationDeferred);
  ledger.advance(60_000);
  const result = await runAiOperation(ctx, reviewSpec());
  assert.equal(requests, 2);
  assert.equal(result.value.findings[0].title, "ok");
});

const continuation = {
  build: (partial: string) => {
    const salvaged = salvagePartialReviewJson(partial);
    return salvaged.findings.length ? { system: "sys CONTINUATION", user: `user ${JSON.stringify(salvaged.findings.map((f: any) => f.title))}` } : null;
  },
  merge: mergeReviewContinuation,
};

test("dropped stream: partial output is kept and the next attempt CONTINUES contextually", async () => {
  const ledger = new FakeAiLedger();
  const full = reviewJson(["first", "second", "third"]);
  const cut = full.indexOf('"third"') - 5; // two complete findings, third cut off mid-object
  let requests = 0;
  const bodies: string[] = [];
  const fetchImpl = (async (_url: string, init: RequestInit) => {
    requests++;
    bodies.push(String(init.body));
    if (requests === 1) return sse([geminiChunk(full.slice(0, 300)), geminiChunk(full.slice(300, cut))], { failAfter: 2 });
    return sse([geminiChunk(JSON.stringify({ summary: "done", verdict: "comment", findings: [{ file: "src/a.ts", line: 3, title: "third" }] }), "STOP")]);
  }) as typeof fetch;
  const ctx = makeCtx(ledger, fetchImpl);
  const spec = reviewSpec({ continuation });

  await assert.rejects(runAiOperation(ctx, spec), AiOperationDeferred);
  ledger.advance(60_000);
  const result = await runAiOperation(ctx, spec);
  assert.equal(requests, 2);
  assert.match(bodies[1], /CONTINUATION/);
  assert.ok(bodies[1].includes("first") && bodies[1].includes("second"), "already-received findings are passed as context");
  assert.deepEqual(result.value.findings.map((f) => f.title), ["first", "second", "third"]);
});

test("hard kill (no fail ever reported): recovered partial output is continued, not discarded", async () => {
  const ledger = new FakeAiLedger();
  const identity = { repositoryId: "repo", prNumber: 7, revisionFingerprint: "fp", configHash: "cfg", batchIndex: 1, phase: "review" as const };
  const dead = await ledger.begin({ identity, provider: "gemini", model: "m", clientKey: "dead", allowContinuation: true });
  assert.equal(dead.action, "send");
  const full = reviewJson(["alpha", "beta"]);
  await ledger.chunks((dead as any).attempt.id, [{ seq: 1, content: full.slice(0, full.indexOf('"beta"') - 30) }]);
  ledger.advance(10 * 60_000);

  let sent = "";
  const fetchImpl = (async (_u: string, init: RequestInit) => {
    sent = String(init.body);
    return sse([geminiChunk(JSON.stringify({ summary: "s", verdict: "comment", findings: [{ file: "src/a.ts", line: 2, title: "beta" }] }), "STOP")]);
  }) as typeof fetch;
  const result = await runAiOperation(makeCtx(ledger, fetchImpl), reviewSpec({ continuation }));
  assert.match(sent, /CONTINUATION/);
  assert.deepEqual(result.value.findings.map((f) => f.title), ["alpha", "beta"]);
});

test("MAX_TOKENS: the truncated response is saved, then continued on the next attempt", async () => {
  const ledger = new FakeAiLedger();
  const full = reviewJson(["a", "b", "c"]);
  let requests = 0;
  const fetchImpl = (async () => {
    requests++;
    if (requests === 1) return sse([geminiChunk(full.slice(0, full.indexOf('"c"') - 35), "MAX_TOKENS", true)]);
    return sse([geminiChunk(JSON.stringify({ summary: "s", verdict: "comment", findings: [{ file: "src/a.ts", line: 3, title: "c" }] }), "STOP")]);
  }) as typeof fetch;
  const ctx = makeCtx(ledger, fetchImpl);
  const spec = reviewSpec({ continuation });
  await assert.rejects(runAiOperation(ctx, spec), AiOperationDeferred);
  assert.equal(ledger.calls.filter((c) => c.kind === "complete").length, 1, "truncated response saved before the failure is reported");
  ledger.advance(60_000);
  const result = await runAiOperation(ctx, spec);
  assert.deepEqual(result.value.findings.map((f) => f.title), ["a", "b", "c"]);
  assert.equal(requests, 2);
});

test("content blocked by the provider is permanent", async () => {
  const ledger = new FakeAiLedger();
  let requests = 0;
  const fetchImpl = (async () => { requests++; return sse([geminiChunk("", "SAFETY")]); }) as typeof fetch;
  await assert.rejects(runAiOperation(makeCtx(ledger, fetchImpl), reviewSpec()), (e: unknown) => e instanceof AiOperationFailed && e.permanent);
  assert.equal(requests, 1);
});

test("other providers: one request per attempt and the same 6-attempt cap (no hidden transport retries)", async () => {
  for (const [provider, env] of [
    ["openai", { AI_PROVIDER: "openai", OPENAI_API_KEY: "sk-test" }],
    ["anthropic", { AI_PROVIDER: "anthropic", ANTHROPIC_API_KEY: "ak-test" }],
    ["azure-openai", { AI_PROVIDER: "azure-openai", AZURE_OPENAI_API_KEY: "az-test", AZURE_OPENAI_ENDPOINT: "https://example.openai.azure.com", AZURE_OPENAI_DEPLOYMENT: "dep" }],
  ] as const) {
    const ledger = new FakeAiLedger();
    let requests = 0;
    const fetchImpl = (async () => { requests++; return new Response("{}", { status: 503 }); }) as typeof fetch;
    const ctx = makeCtx(ledger, fetchImpl, { env: env as Record<string, string> });
    for (let tick = 0; tick < 9; tick++) {
      try { await runAiOperation(ctx, reviewSpec()); } catch (error) {
        if (error instanceof AiOperationDeferred) ledger.advance(16 * 60_000);
        else if (!(error instanceof AiOperationFailed)) throw error;
      }
    }
    assert.equal(requests, MAX_ATTEMPTS, `${provider}: exactly 6 requests`);
  }
});

test("deadline-aware: not enough invocation time → no attempt is begun or counted", async () => {
  const ledger = new FakeAiLedger();
  let requests = 0;
  const fetchImpl = (async () => { requests++; return sse([]); }) as typeof fetch;
  const ctx = makeCtx(ledger, fetchImpl, { deadlineAt: ledger.now + 30_000, minAttemptWindowMs: 60_000 });
  await assert.rejects(runAiOperation(ctx, reviewSpec()), AiDeadlineError);
  assert.equal(requests, 0);
  assert.equal(ledger.calls.length, 0, "the deadline gate runs BEFORE begin");
});

test("lease loss aborts the request and reports nothing as a provider failure", async () => {
  const ledger = new FakeAiLedger();
  const abort = new AbortController();
  const fetchImpl = ((_url: string, init: RequestInit) => new Promise<Response>((_resolve, reject) => {
    init.signal?.addEventListener("abort", () => reject(init.signal?.reason));
    setTimeout(() => abort.abort(new LeaseLostError("renewal_rejected")), 10);
  })) as typeof fetch;
  await assert.rejects(runAiOperation(makeCtx(ledger, fetchImpl, { externalAbort: abort.signal }), reviewSpec()), LeaseLostError);
  assert.ok(!ledger.calls.some((c) => c.kind === "fail"));
});

test("secrets, prompts and response bodies are never logged", async () => {
  const logged: string[] = [];
  const originals = { info: console.info, warn: console.warn, error: console.error, log: console.log };
  for (const level of ["info", "warn", "error", "log"] as const) {
    console[level] = (...args: unknown[]) => { logged.push(args.map(String).join(" ")); };
  }
  try {
    const ledger = new FakeAiLedger();
    const fetchImpl = (async () => new Response('{"error":{"message":"SECRET-RESPONSE-BODY"}}', { status: 503 })) as typeof fetch;
    await assert.rejects(runAiOperation(makeCtx(ledger, fetchImpl), reviewSpec({ user: "SECRET-PROMPT-TEXT" })), AiOperationDeferred);
    const ok = new FakeAiLedger();
    await runAiOperation(makeCtx(ok, (async () => sse([geminiChunk(reviewJson(["SECRET-FINDING-TITLE"]), "STOP")])) as typeof fetch), reviewSpec());
  } finally {
    Object.assign(console, originals);
  }
  const output = logged.join("\n");
  for (const secret of [SECRET_KEY, "SECRET-RESPONSE-BODY", "SECRET-PROMPT-TEXT", "SECRET-FINDING-TITLE"]) {
    assert.ok(!output.includes(secret), `log output must not contain ${secret}`);
  }
});

test("salvage + merge: only fully received findings are kept; duplicates are dropped", () => {
  const partial = '{"summary":"s","verdict":"comment","findings":[{"file":"a.ts","line":1,"title":"A"},{"file":"b.ts","line":2,"title":"B"},{"file":"c.ts","line":3,"ti';
  const salvaged = salvagePartialReviewJson(partial);
  assert.equal(salvaged.complete, false);
  assert.deepEqual(salvaged.findings.map((f: any) => f.title), ["A", "B"]);
  const merged = JSON.parse(mergeReviewContinuation(partial, '{"findings":[{"file":"b.ts","line":2,"title":"b"},{"file":"c.ts","line":3,"title":"C"}]}') as string);
  assert.deepEqual(merged.findings.map((f: any) => f.title), ["A", "B", "C"]);
  assert.equal(mergeReviewContinuation(partial, "garbage"), null);
});
