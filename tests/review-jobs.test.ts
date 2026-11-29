// tests/review-jobs.test.ts
/**
 * V5.2 runner + worker-dispatcher integration tests against an in-process
 * fake Control Plane implementing the new durable contract:
 *   register → claim (recovered flag) → bind → critical review-events
 *   (idempotent) → checkpoints + completion events (one transaction)
 *   → attemptLedger (unknown/completed/failed) → finalize.
 * Gemini is scripted; no real network. Scenarios (§8):
 *   success flow · forced-interrupt resume (zero re-burn) · no-automatic-
 *   retries (503 + invalid JSON stop the run) · resume starts at the failed
 *   batch · uncertainty gate requires confirmation · lease loss · publish
 *   reconciliation · dispatcher fast-ack + scheduling failure + auth.
 */
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";

process.env.REVIEW_LEASE_RENEW_INTERVAL_MS = "100";
process.env.REVIEW_TIME_BUDGET_MS = "240000";
process.env.RECONCILE_RECHECK_DELAY_MS = "20";
process.env.RECONCILE_MAX_ROUNDS = "2";
process.env.PLATFORM_URL = "http://127.0.0.1:0";
process.env.PROJECT_ID = "proj1";
process.env.WEBHOOK_SECRET = "s3cret";
process.env.GEMINI_API_KEY = "fake-key";
delete process.env.WORKER_DISABLED;
delete process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH;

const runnerModule = await import("../src/lib/review-jobs/runner.ts");
const runReviewJob = runnerModule.runReviewJob;
type ReviewJobSpec = Parameters<typeof runReviewJob>[0]["spec"];
type ProviderReviewAdapter = Parameters<typeof runReviewJob>[0]["adapter"];
const dispatcherModule = await import("../src/lib/review-jobs/worker-dispatcher.ts");
const dispatchNextWorkerJob = dispatcherModule.dispatchNextWorkerJob;
const workerAuthorized = dispatcherModule.workerAuthorized;
const { buildReviewMarker, computeRevisionFingerprint } = await import("../src/lib/reviewer-core/review-checkpoints.ts");

// ── Fake Control Plane (V5.2 contract) ──────────────────────────────────────

type RunRow = {
  id: string; status: string; failureClass?: string | null; leaseToken?: string | null;
  leaseEpoch: number; lastHeartbeatAt: number; publishState: string; publishAttempts: number;
  errorMsg?: string | null; externalEventId?: string | null; nextEventSeq: number;
  provider: string; repositoryId: string; prNumber: number; revision: string;
  jobPayload: any; traceId?: string | null;
};

function createFakeControlPlane() {
  const runs = new Map<string, RunRow>();
  const checkpoints = new Map<string, any>();
  const events: any[] = [];
  const eventKeys = new Set<string>();
  const ledger = new Map<string, { attempts: number; lastOutcome: string }>();
  const finalized: any[] = [];
  const geminiLog: Array<{ kind: "started" | "response" }> = [];
  let renewBehavior: "grant" | "reject" = "grant";
  let checkpointsBehavior: "ok" | "fail500" = "ok";
  let eventsBehavior: "ok" | "fail500" = "ok";

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const json = body ? JSON.parse(body) : {};
      const reply = (payload: any, status = 200) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      };
      const path = req.url?.split("?")[0] ?? "";
      const run = json.runId ? runs.get(json.runId) : undefined;
      const owned = () => run && run.status === "running" && run.leaseToken === json.leaseToken
        && run.leaseEpoch === json.leaseEpoch && Date.now() - run.lastHeartbeatAt < 300_000;

      if (path === "/api/ingest/review-jobs/register") {
        const runId = "run-" + crypto.randomUUID().slice(0, 8);
        runs.set(runId, {
          id: runId, status: "queued", leaseEpoch: 0, lastHeartbeatAt: 0,
          publishState: "none", publishAttempts: 0, nextEventSeq: 1,
          provider: json.provider, repositoryId: json.repositoryId, prNumber: json.prNumber,
          revision: json.provisionalRevision, jobPayload: json.jobPayload ?? {}, traceId: json.traceId ?? null,
        });
        return reply({ queued: true, runId, existed: false, pendingUpdate: false }, 201);
      }
      if (path === "/api/ingest/review-jobs/claim") {
        if (!run) return reply({ claimed: false, reason: "not_found" });
        if (run.status === "running" && run.leaseToken === json.leaseToken) {
          run.lastHeartbeatAt = Date.now();
          return reply({ claimed: true, resumed: true, runId: run.id, leaseToken: run.leaseToken, leaseEpoch: run.leaseEpoch, leaseTtlMs: 300000 });
        }
        if (run.status === "running" && Date.now() - run.lastHeartbeatAt < 300_000) return reply({ claimed: false, reason: "already_running" });
        if (run.status === "failed") return reply({ claimed: false, reason: "failed_requires_user_resume" });
        run.status = "running";
        run.leaseToken = "lease-" + crypto.randomUUID().slice(0, 8);
        run.leaseEpoch += 1;
        run.lastHeartbeatAt = Date.now();
        return reply({ claimed: true, resumed: true, recovered: json.leaseToken ? true : run.leaseEpoch > 1, runId: run.id, leaseToken: run.leaseToken, leaseEpoch: run.leaseEpoch, leaseTtlMs: 300000 });
      }
      if (path === "/api/ingest/review-jobs/claim-next") {
        for (const candidate of runs.values()) {
          if (["queued", "interrupted"].includes(candidate.status) || (candidate.status === "running" && Date.now() - candidate.lastHeartbeatAt > 300_000)) {
            candidate.status = "running";
            candidate.leaseToken = "lease-" + crypto.randomUUID().slice(0, 8);
            candidate.leaseEpoch += 1;
            candidate.lastHeartbeatAt = Date.now();
            return reply({ claimed: true, runId: candidate.id, leaseToken: candidate.leaseToken, leaseEpoch: candidate.leaseEpoch, run: { provider: candidate.provider, repositoryId: candidate.repositoryId, prNumber: candidate.prNumber, eventType: candidate.eventType ?? "git.pullrequest.updated", revision: candidate.revision, jobPayload: candidate.jobPayload, traceId: candidate.traceId } });
          }
        }
        return reply({ claimed: false, reason: "empty" });
      }
      if (path === "/api/ingest/review-jobs/bind") {
        if (!owned()) return reply({ bound: false, reason: "stale_ownership" }, 409);
        run.externalEventId = json.canonical?.externalEventId;
        return reply({ bound: true, runId: run.id, leaseToken: run.leaseToken, leaseEpoch: run.leaseEpoch, leaseTtlMs: 300000 });
      }
      if (path === "/api/ingest/review-jobs/renew") {
        if (renewBehavior === "reject") return reply({ owned: false, reason: "expired" });
        if (!owned()) return reply({ owned: false, reason: "stale" });
        run.lastHeartbeatAt = Date.now();
        return reply({ owned: true });
      }
      if (path === "/api/ingest/review-jobs/publish-intent") {
        if (!owned()) return reply({ granted: false, reason: "stale_ownership" }, 409);
        if (run.publishState === "published") return reply({ granted: false, reason: "already_published" }, 409);
        run.publishState = "publishing";
        run.publishAttempts += 1;
        return reply({ granted: true });
      }
      if (path === "/api/ingest/review-jobs/publish-confirm") {
        if (!owned()) return reply({ confirmed: false, reason: "state_changed" }, 409);
        run.publishState = "published";
        return reply({ confirmed: true });
      }
      if (path === "/api/ingest/review-jobs/publish-reset") {
        if (!owned()) return reply({ reset: false }, 409);
        run.publishState = "none";
        return reply({ reset: true });
      }
      if (path === "/api/ingest/review-jobs/supersede") {
        if (!owned()) return reply({ superseded: false }, 409);
        run.status = "superseded";
        return reply({ superseded: true });
      }
      if (path === "/api/ingest/review-jobs/finalize") {
        if (!owned()) return reply({ stale: true }, 409);
        run.status = json.status;
        run.failureClass = json.failureClass ?? null;
        finalized.push(json);
        return reply({ finalized: true, followUpRunId: null, cleanedCheckpoints: 0 });
      }
      if (path === "/api/ingest/review-checkpoints" && req.method === "POST") {
        if (checkpointsBehavior === "fail500") return reply({ error: "db down" }, 500);
        if (!owned()) return reply({ stale: true }, 409);
        for (const cp of json.checkpoints ?? []) checkpoints.set(`${cp.checkpointType}:${cp.batchIndex}`, cp);
        for (const e of json.events ?? []) {
          if (e.idempotencyKey && eventKeys.has(e.idempotencyKey)) continue;
          if (e.idempotencyKey) eventKeys.add(e.idempotencyKey);
          events.push(e);
        }
        for (const entry of json.attemptLedger ?? []) {
          const key = `${entry.phase}:${entry.batchIndex}`;
          const prev = ledger.get(key) ?? { attempts: 0, lastOutcome: "none" };
          ledger.set(key, { attempts: prev.attempts + (entry.outcome === "unknown" ? 1 : 0), lastOutcome: entry.outcome });
        }
        return reply({ saved: (json.checkpoints ?? []).length });
      }
      if (path === "/api/ingest/review-checkpoints" && req.method === "GET") {
        return reply({
          batches: [...checkpoints.values()].map((cp) => ({ ...cp, provider: "stub", model: null, usage: null })),
          jsonAttempts: [...ledger.entries()].map(([key, v]) => ({ batchIndex: Number(key.split(":")[1]), phase: key.split(":")[0], attempts: v.attempts })),
          aiAttempts: [...ledger.entries()].map(([key, v]) => ({ batchIndex: Number(key.split(":")[1]), phase: key.split(":")[0], lastOutcome: v.lastOutcome })),
          plan: null,
        });
      }
      if (path === "/api/ingest/review-events") {
        if (eventsBehavior === "fail500") return reply({ error: "db down" }, 500);
        if (!owned()) return reply({ stale: true }, 409);
        let appended = 0;
        for (const e of json.events ?? []) {
          if (e.idempotencyKey && eventKeys.has(e.idempotencyKey)) continue;
          if (e.idempotencyKey) eventKeys.add(e.idempotencyKey);
          events.push(e);
          appended++;
        }
        return reply({ appended, duplicates: (json.events ?? []).length - appended });
      }
      if (path === "/api/ingest/reviews") return reply({ success: true, runId: "structured" }, 201);
      reply({ error: "unknown" }, 404);
    });
  });

  return {
    server, runs, checkpoints, events, eventKeys, ledger, finalized, geminiLog,
    setRenewBehavior(v: "grant" | "reject") { renewBehavior = v; },
    setCheckpointsBehavior(v: "ok" | "fail500") { checkpointsBehavior = v; },
    setEventsBehavior(v: "ok" | "fail500") { eventsBehavior = v; },
    async listen(): Promise<string> {
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    },
    close(): void { server.close(); },
  };
}

// ── Fake Gemini ─────────────────────────────────────────────────────────────

const realFetch = globalThis.fetch;
const geminiCalls: Array<{ body: any }> = [];
let geminiScript: Array<() => any> = [];

function installFetchInterceptor(): void {
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input?.url ?? "";
    if (url.includes("generativelanguage.googleapis.com")) {
      const body = JSON.parse(init?.body ?? "{}");
      geminiCalls.push({ body });
      const respond = geminiResponses.length > 0 ? geminiResponses.shift() : reviewJson();
      const payload = respond();
      return new Response(JSON.stringify(payload), { status: 200, headers: { "content-type": "application/json" } });
    }
    return realFetch(input, init);
  }) as typeof fetch;
}
let geminiResponses: Array<() => any> = [];
const reviewJson = (findings: any[] = [], verdict = "comment") => () => ({
  candidates: [{ content: { parts: [{ text: JSON.stringify({ summary: "s", verdict, findings }) }] }, finishReason: "STOP" }],
  usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5, thoughtsTokenCount: 2, totalTokenCount: 17 },
});
const httpError = (status: number) => () => ({ error: { code: status, message: "boom" } });

// ── Stub adapter + helpers ──────────────────────────────────────────────────

function twoBatchDiff(): string {
  const pad = "// " + "x".repeat(64_000) + "\n";
  return [
    `diff --git a/features/alpha/file.ts b/features/alpha/file.ts`, `--- a/features/alpha/file.ts`, `+++ b/features/alpha/file.ts`,
    `@@ -0,0 +1,2 @@`, `+export const alpha = 1;`, pad,
    `diff --git a/features/beta/file.ts b/features/beta/file.ts`, `--- a/features/beta/file.ts`, `+++ b/features/beta/file.ts`,
    `@@ -0,0 +1,2 @@`, `+export const beta = 1;`, pad,
  ].join("\n");
}
function smallDiff(): string {
  return [
    `diff --git a/features/alpha/file.ts b/features/alpha/file.ts`,
    `--- a/features/alpha/file.ts`,
    `+++ b/features/alpha/file.ts`,
    `@@ -0,0 +1,1 @@`,
    `+export const alpha = 1;`,
  ].join("\n");
}

function stubAdapter(spec: any, diff: string, overrides: any = {}): ProviderReviewAdapter {
  return {
    async fetchCurrentRefs() { return { headSha: spec.headSha, baseSha: "base-1" }; },
    async buildDiff() { return { diff }; },
    async fetchPrMetadata() { return { title: "PR", user: "tester", body: null }; },
    async publishToProvider() { return { source: "stub" }; },
    async findPublishedMarker() { return { found: false }; },
    renderComment: (f: any) => `c:${f.title}`,
    ...overrides,
  };
}

async function seedJob(headSha = "head-1"): Promise<{ spec: ReviewJobSpec; runId: string }> {
  const registered = await realFetch(`${process.env.PLATFORM_URL}/api/ingest/review-jobs/register`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-project-id": "proj1", authorization: "Bearer s3cret" },
    body: JSON.stringify({ provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, provisionalRevision: headSha, eventType: "git.pullrequest.updated" }),
  });
  const data = await registered.json();
  return {
    spec: {
      provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, headSha,
      eventType: "git.pullrequest.updated", traceId: null, jobPayload: { title: "Test PR" },
    },
    runId: data.runId,
  };
}

beforeEach(() => {
  geminiCalls.length = 0;
  geminiResponses = [];
});

// ── Scenarios ───────────────────────────────────────────────────────────────

test("success flow: events + checkpoints + ledger completed + publish", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson(), reviewJson(), reviewJson()];
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(spec, twoBatchDiff()), runId });

  assert.equal(outcome.status, "success");
  assert.equal(cp.runs.get(runId)!.status, "success");
  assert.equal(geminiCalls.length, 3, "planning + 2 batches");
  assert.ok(cp.events.some((e) => e.event === "job_claimed"));
  assert.ok(cp.events.some((e) => e.event === "bind" || e.stage === "identity"));
  assert.ok(cp.events.some((e) => e.event === "batch_completed" && e.batchIndex === 1));
  assert.ok(cp.events.some((e) => e.event === "ai_attempt_completed"));
  assert.equal(cp.ledger.get("review:1")?.lastOutcome, "completed");
  assert.equal(cp.finalized.at(-1)?.status, "success");
  cp.close();
});

test("Gemini 503 stops the run with NO automatic retry (V5.2 §2)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  // Batch 1 OK, batch 2 → 503 (scripted as HTTP error body via error payload).
  geminiResponses = [reviewJson(), reviewJson(), () => ({ error: { code: 503, message: "unavailable" } })];
  // The interceptor always returns 200 with the payload; simulate 503 as a
  // MAX_TOKENS-style hard failure instead: use an invalid-JSON payload.
  geminiResponses = [reviewJson(), reviewJson(), () => { throw new Error("skip"); }];
  // Simpler + faithful: second batch returns 503 through a failed HTTP response
  // is covered by the interceptor returning 200 — so test the no-retry policy
  // via invalid JSON (below) and via a thrown provider error here by making
  // fetch reject for the 2nd batch:
  geminiResponses = [reviewJson(), reviewJson()];
  const real = realFetch;
  let batch2Failed = false;
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input?.url ?? "";
    if (url.includes("generativelanguage.googleapis.com")) {
      const body = JSON.parse(init?.body ?? "{}");
      geminiCalls.push({ body });
      if (JSON.stringify(body).includes("beta")) {
        batch2Failed = true;
        return new Response(JSON.stringify({ error: { code: 503, message: "unavailable" } }), { status: 503 });
      }
      const respond = geminiResponses.shift() ?? geminiResponses[0];
      return new Response(JSON.stringify(respond()), { status: 200 });
    }
    return real(input, init);
  }) as typeof fetch;

  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(spec, twoBatchDiff()), runId });

  assert.equal(outcome.status, "failed");
  const run = cp.runs.get(runId)!;
  assert.equal(run.status, "failed");
  assert.equal(run.failureClass, "transient");
  assert.equal(batch2Failed, true, "batch 2 hit the 503");
  const batch2Calls = geminiCalls.filter((c) => JSON.stringify(c.body).includes("beta") && JSON.stringify(c.body).includes("diff --git")).length;
  assert.equal(batch2Calls, 1, "NO automatic retry — exactly one attempt for the failing batch");
  assert.ok(cp.checkpoints.has("batch:1"), "batch 1 checkpoint preserved");
  assert.ok(cp.events.some((e) => e.event === "batch_failed" && e.batchIndex === 2));
  assert.ok(cp.events.some((e) => e.event === "ai_attempt_failed" || (e.event === "ai_attempt_finished" && e.httpStatus === 503)));
  cp.close();
});

test("invalid JSON stops the run with NO corrective call (V5.2 §2)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [() => ({ candidates: [{ content: { parts: [{ text: "not json at all" }] }, finishReason: "STOP" }] })];
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });

  assert.equal(outcome.status, "failed");
  assert.equal(geminiCalls.length, 1, "single attempt — no corrective call");
  assert.ok(cp.events.some((e) => e.event === "json_rejected"));
  assert.ok(cp.events.some((e) => e.event === "batch_failed"));
  const run = cp.runs.get(runId)!;
  assert.equal(run.status, "failed");
  assert.equal(run.failureClass, "transient", "json contract failure is transient → Resume authorizes the replacement");
  cp.close();
});

test("provider timeout is durable unknown and Resume still requires confirmation", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  const previousTimeout = process.env.GEMINI_REQUEST_TIMEOUT_MS;
  process.env.GEMINI_REQUEST_TIMEOUT_MS = "1000";
  let providerCalls = 0;
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input?.url ?? "";
    if (url.includes("generativelanguage.googleapis.com")) {
      providerCalls++;
      const signal = init?.signal as AbortSignal;
      return new Promise<Response>((_resolve, reject) => {
        const abort = () => reject(signal.reason);
        if (signal.aborted) abort();
        else signal.addEventListener("abort", abort, { once: true });
      });
    }
    return realFetch(input, init);
  }) as typeof fetch;

  try {
    const { spec, runId } = await seedJob();
    const first = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
    assert.equal(first.status, "failed");
    assert.equal(providerCalls, 1, "the timed-out provider request is not automatically retried");
    assert.equal(cp.ledger.get("review:1")?.lastOutcome, "unknown");
    assert.ok(!cp.checkpoints.has("batch:1"), "a timed-out response is not checkpointed");
    assert.ok(cp.events.some((event) =>
      event.event === "ai_attempt_unknown" && event.phase === "review" &&
      event.batchIndex === 1 && event.provider === "gemini" &&
      event.detail === "provider_request_timeout"
    ));

    // A Resume without confirmation cannot resend a request with an uncertain
    // provider outcome.
    cp.runs.get(runId)!.status = "queued";
    installFetchInterceptor();
    geminiResponses = [reviewJson()];
    const unconfirmed = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
    assert.equal(unconfirmed.status, "interrupted");
    assert.equal(providerCalls, 1);
    assert.equal(geminiCalls.length, 0);

    // Explicit confirmation authorizes the replacement attempt and checkpoint.
    cp.ledger.set("review:1", { attempts: 1, lastOutcome: "confirmed" });
    cp.runs.get(runId)!.status = "queued";
    const resumed = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
    assert.equal(resumed.status, "success");
    assert.equal(geminiCalls.length, 1);
    assert.equal(cp.ledger.get("review:1")?.lastOutcome, "completed");
  } finally {
    globalThis.fetch = realFetch;
    if (previousTimeout === undefined) delete process.env.GEMINI_REQUEST_TIMEOUT_MS;
    else process.env.GEMINI_REQUEST_TIMEOUT_MS = previousTimeout;
    cp.close();
  }
});

test("forced interruption → resume starts at the FAILED/UNSAVED batch, zero re-burn (V5.2 §3)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  // Batches 1-2 OK; batch 3 hits a 503 → failed. Resume (queued reset) →
  // batches 1-2 restored, batch 3 re-attempted successfully.
  process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH = "0"; // unused here
  delete process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH;
  const spec0 = await seedJob();
  geminiResponses = [reviewJson(), reviewJson()];
  let batch3Attempt = 0;
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input?.url ?? "";
    if (url.includes("generativelanguage.googleapis.com")) {
      const body = JSON.parse(init?.body ?? "{}");
      geminiCalls.push({ body });
      const isBatchWithGamma = JSON.stringify(body).includes("gamma") && JSON.stringify(body).includes("diff --git");
      if (isBatchWithGamma) {
        batch3Attempt++;
        if (batch3Attempt === 1) return new Response(JSON.stringify({ error: { code: 503 } }), { status: 503 });
      }
      const respond = reviewJson();
      return new Response(JSON.stringify(respond()), { status: 200 });
    }
    return realFetch(input, init);
  }) as typeof fetch;

  const gammaPad = "// " + "g".repeat(60_000) + "\n";
  const threeBatchDiff = twoBatchDiff() + [
    `diff --git a/features/gamma/file.ts b/features/gamma/file.ts`, `--- a/features/gamma/file.ts`, `+++ b/features/gamma/file.ts`,
    `@@ -0,0 +1,2 @@`, `+export const gamma = 1;`, gammaPad,
  ].join("\n");
  const outcome1 = await runReviewJob({ spec: spec0.spec, adapter: stubAdapter(spec0.spec, threeBatchDiff), runId: spec0.runId });
  assert.equal(outcome1.status, "failed");
  assert.ok(cp.checkpoints.has("batch:1") && cp.checkpoints.has("batch:2"), "batches 1-2 saved");
  assert.ok(!cp.checkpoints.has("batch:3"), "batch 3 NOT saved (failed)");

  // User authorizes: reset failed → queued (Resume endpoint semantics).
  cp.runs.get(spec0.runId)!.status = "queued";
  const geminiBefore = geminiCalls.length;
  const gammaCallsBefore = batch3Attempt;
  const outcome2 = await runReviewJob({ spec: spec0.spec, adapter: stubAdapter(spec0.spec, threeBatchDiff), runId: spec0.runId });
  assert.equal(outcome2.status, "success");
  assert.equal(batch3Attempt - gammaCallsBefore, 1, "batch 3 re-attempted exactly once");
  const alphaBetaBatchCalls = geminiCalls.slice(geminiBefore).filter((c) => JSON.stringify(c.body).includes("diff --git") && (JSON.stringify(c.body).includes("alpha") || JSON.stringify(c.body).includes("beta")) && !JSON.stringify(c.body).includes("gamma")).length;
  assert.equal(alphaBetaBatchCalls, 0, "ZERO AI calls for completed batches 1-2 (planning re-call allowed)");
  assert.equal(cp.runs.get(spec0.runId)!.status, "success");
  cp.close();
});

test("uncertain AI outcome requires explicit confirmation (V5.2 §3)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  const { spec, runId } = await seedJob();
  const outcome1 = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
  assert.equal(outcome1.status, "success");
  // Simulate a hard kill AFTER ai_attempt_started but before the outcome:
  // ledger flips to 'unknown' AND the batch checkpoint is absent (never saved).
  cp.checkpoints.clear();
  cp.ledger.set("review:1", { attempts: 1, lastOutcome: "unknown" });

  // Automatic/next dispatch must NOT re-send the AI request.
  cp.runs.get(runId)!.status = "queued";
  geminiCalls.length = 0;
  const outcome2 = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
  assert.equal(outcome2.status, "interrupted");
  assert.equal(geminiCalls.length, 0, "no replacement request without confirmation");
  assert.equal(cp.runs.get(runId)!.status, "interrupted");

  // Explicit user confirmation (Resume clears 'unknown' → 'confirmed').
  cp.ledger.set("review:1", { attempts: 1, lastOutcome: "confirmed" });
  cp.setRenewBehavior("grant");
  cp.runs.get(runId)!.status = "queued";
  const outcome3 = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
  assert.equal(outcome3.status, "success");
  assert.equal(geminiCalls.length, 1, "confirmed → exactly one replacement request");
  cp.close();
});

test("checkpoint persistence failure prevents batch completion (V5.2 §5)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  cp.setCheckpointsBehavior("fail500");
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
  assert.equal(outcome.status, "interrupted", "persistence failure stops the run");
  assert.equal(cp.checkpoints.size, 0, "no checkpoint stored");
  assert.equal(cp.events.filter((e) => e.event === "batch_completed").length, 0, "no false batch_completed");
  const run = cp.runs.get(runId)!;
  assert.notEqual(run.status, "success");
  cp.close();
});

test("critical event persistence failure stops stage progression (V5.2 §2A)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  cp.setEventsBehavior("fail500");
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
  assert.equal(outcome.status, "interrupted", "critical event loss → interrupted (retryable), not success");
  assert.notEqual(cp.runs.get(runId)!.status, "success");
  cp.close();
});

test("lease loss: rejected renewals stop the worker before publish", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  cp.setRenewBehavior("reject");
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(spec, smallDiff()), runId });
  assert.equal(outcome.status, "interrupted");
  assert.equal(outcome.reason, "lease_lost");
  assert.notEqual(cp.runs.get(runId)!.status, "success");
  cp.close();
});

test("uncertain publish: reconciliation confirms the landed marker without republishing", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  const { spec, runId } = await seedJob();
  let publishAttempts = 0;
  const adapter = stubAdapter(spec, smallDiff(), {
    async publishToProvider() {
      publishAttempts++;
      if (publishAttempts === 1) throw new Error("connection reset before response");
      return { source: "stub", attempt: publishAttempts };
    },
    async findPublishedMarker() {
      return { found: publishAttempts >= 1, ref: { source: "stub" } };
    },
  });
  const outcome = await runReviewJob({ spec, adapter, runId });
  assert.equal(outcome.status, "success");
  assert.equal(publishAttempts, 1, "reconciliation confirms without republishing");
  cp.close();
});

// ── Dispatcher (worker route) scenarios ─────────────────────────────────────

test("workerAuthorized: valid/invalid/missing CRON_SECRET", async () => {
  const makeRequest = (auth?: string) => new Request("https://x/api/review-worker", { headers: auth ? { authorization: auth } : {} }) as any;
  process.env.CRON_SECRET = "dp-secret-123";
  assert.equal(workerAuthorized(makeRequest("Bearer dp-secret-123")), true);
  assert.equal(workerAuthorized(makeRequest("Bearer wrong")), false);
  assert.equal(workerAuthorized(makeRequest()), false);
  delete process.env.CRON_SECRET;
  assert.equal(workerAuthorized(makeRequest("Bearer anything")), true, "dev mode open without secret");
});

test("dispatch: claims, schedules via after()-injected callback, returns before completion", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  const { spec, runId } = await seedJob();

  const scheduled: Array<() => Promise<void>> = [];
  const result = await dispatchNextWorkerJob((work) => scheduled.push(work), { adapterFactory: (s) => stubAdapter(s, smallDiff()) });
  assert.deepEqual(result, { ok: true, claimed: true, runId: result.runId });
  assert.equal(scheduled.length, 1);
  assert.equal(geminiCalls.length, 0, "no review work in the request path");
  await scheduled[0]();
  assert.equal(geminiCalls.length, 1);
  assert.equal(cp.runs.get(result.runId!)!.status, "success");
  cp.close();
});

test("repeated dispatches cannot claim the same active job; empty queue is fast", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  await seedJob();
  const scheduled: Array<() => Promise<void>> = [];
  const first = await dispatchNextWorkerJob((work) => scheduled.push(work), { adapterFactory: (s) => stubAdapter(s, smallDiff()) });
  assert.equal(first.claimed, true);
  const second = await dispatchNextWorkerJob(() => { throw new Error("must not schedule"); });
  assert.equal(second.claimed, false);
  const emptyStart = Date.now();
  const third = await dispatchNextWorkerJob(() => { throw new Error("must not schedule"); });
  assert.equal(third.claimed, false);
  assert.ok(Date.now() - emptyStart < 3000);
  await scheduled[0]();
  cp.close();
});

test("scheduling failure after claim: job stays leased, recoverable via expiry", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  const { spec, runId } = await seedJob();
  const result = await dispatchNextWorkerJob(() => { throw new Error("after() unavailable"); }, { adapterFactory: (s) => stubAdapter(s, smallDiff()) });
  assert.equal(result.claimed, true);
  assert.equal(result.schedulingFailed, true);
  const run = cp.runs.get(runId)!;
  assert.equal(run.status, "running");
  run.lastHeartbeatAt = Date.now() - 400_000; // simulate lease expiry
  const scheduledRecovery: Array<() => Promise<void>> = [];
  const recovery = await dispatchNextWorkerJob((work) => scheduledRecovery.push(work), { adapterFactory: (s) => stubAdapter(s, smallDiff()) });
  assert.equal(recovery.claimed, true, "recovered after lease expiry");
  await scheduledRecovery[0]();
  assert.equal(cp.runs.get(runId)!.status, "success");
  cp.close();
});

test("long background work survives well past the dispatch response (62s, mocked/local)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  geminiResponses = [reviewJson()];
  const { spec, runId } = await seedJob();
  const adapter = stubAdapter(spec, smallDiff(), {
    async buildDiff() {
      await new Promise((resolve) => setTimeout(resolve, 62_000));
      return { diff: smallDiff() };
    },
  });
  const scheduled: Array<() => Promise<void>> = [];
  const dispatchAt = Date.now();
  const result = await dispatchNextWorkerJob((work) => scheduled.push(work), { adapterFactory: () => adapter });
  const latency = Date.now() - dispatchAt;
  assert.equal(result.claimed, true);
  assert.ok(latency < 5_000, `dispatch responded in ${latency}ms`);
  const backgroundStart = Date.now();
  await scheduled[0]();
  assert.ok(Date.now() - backgroundStart >= 60_000, "background ran >30s scheduler timeout");
  assert.equal(cp.runs.get(runId)!.status, "success");
  cp.close();
});
