// tests/review-jobs.test.ts
/**
 * V6 runner + worker-dispatcher integration tests against an in-process fake
 * Control Plane implementing the durable AI contract:
 *   claim / claim-next (retry_wait + title) / bind / renew / publish-* /
 *   finalize (success|failed|interrupted|retry_wait) / checkpoints
 *   (+attemptCheckpointed) / review-ai/{begin,chunks,complete,fail} /
 *   pr-title/{begin,generated,outcome}.
 * The AI provider is a scripted fetch — NO real AI request is ever made.
 * Scenarios: success + finalize-before-report ordering · retryable failure →
 * retry_wait → resume with zero re-burn · permanent failure · 6-attempt
 * exhaustion · checkpoint-write failure reuses the saved response · deadline ·
 * lease loss · unacknowledged finalize · worker endpoint failures/probe ·
 * stale-revision fix · PR title exactly once.
 */
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import { FakeAiLedger } from "./helpers/fake-ai-ledger.ts";
import { LeaseLostError } from "../src/lib/reviewer-core/review-checkpoints.ts";

process.env.REVIEW_LEASE_RENEW_INTERVAL_MS = "100";
process.env.RECONCILE_RECHECK_DELAY_MS = "20";
process.env.RECONCILE_MAX_ROUNDS = "2";
process.env.PLATFORM_URL = "http://127.0.0.1:0";
process.env.PROJECT_ID = "proj1";
process.env.WEBHOOK_SECRET = "s3cret";
process.env.GEMINI_API_KEY = "fake-key";
process.env.AI_PROVIDER = "gemini";
process.env.GEMINI_MODEL = "gemini-3.1-pro-preview";
process.env.CRON_SECRET = "cron-secret";
delete process.env.WORKER_DISABLED;
delete process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH;

const runnerModule = await import("../src/lib/review-jobs/runner.ts");
const runReviewJob = runnerModule.runReviewJob;
type ReviewJobSpec = Parameters<typeof runReviewJob>[0]["spec"];
type ProviderReviewAdapter = Parameters<typeof runReviewJob>[0]["adapter"];
const dispatcher = await import("../src/lib/review-jobs/worker-dispatcher.ts");

// ── Fake Control Plane ──────────────────────────────────────────────────────

type RunRow = {
  id: string; status: string; leaseToken?: string | null; leaseEpoch: number; lastHeartbeatAt: number;
  publishState: string; provider: string; repositoryId: string; prNumber: number; revision: string;
  jobPayload: any; traceId?: string | null; retryNotBefore: number | null; failureClass?: string | null;
};

function createFakeControlPlane() {
  const ledger = new FakeAiLedger();
  ledger.now = Date.now();
  const runs = new Map<string, RunRow>();
  const checkpoints = new Map<string, any>();
  let plan: any = null;
  const events: any[] = [];
  const callLog: string[] = [];
  const finalized: any[] = [];
  const checkpointedAttempts: string[] = [];
  const titleOp = { state: "none", claimToken: null as string | null, generated: null as string | null, original: null as string | null, outcome: null as string | null, applyAttempts: 0 };
  const behavior = { renew: "grant" as "grant" | "reject", checkpoints: "ok" as "ok" | "fail_batches", finalize: "ok" as "ok" | "conflict" };

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const json = body ? JSON.parse(body) : {};
      const reply = (payload: any, status = 200) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(payload)); };
      const path = req.url?.split("?")[0] ?? "";
      callLog.push(path.replace("/api/ingest/", ""));
      const run = json.runId ? runs.get(json.runId) : undefined;
      const owned = () => !!run && run.status === "running" && run.leaseToken === json.leaseToken && run.leaseEpoch === json.leaseEpoch;
      const fenceOk = () => (json.titleOperationId ? json.claimToken === titleOp.claimToken : owned());
      const dueAt = (row: RunRow) => row.retryNotBefore === null || row.retryNotBefore <= ledger.now;
      const lease = (row: RunRow) => { row.status = "running"; row.leaseToken = "lease-" + crypto.randomUUID().slice(0, 8); row.leaseEpoch += 1; row.lastHeartbeatAt = Date.now(); row.retryNotBefore = null; };

      if (path === "/api/ingest/review-jobs/register") {
        const runId = "run-" + crypto.randomUUID().slice(0, 8);
        runs.set(runId, { id: runId, status: "queued", leaseEpoch: 0, lastHeartbeatAt: 0, publishState: "none", provider: json.provider, repositoryId: json.repositoryId, prNumber: json.prNumber, revision: json.provisionalRevision, jobPayload: json.jobPayload ?? {}, traceId: null, retryNotBefore: null });
        return reply({ queued: true, runId, existed: false, pendingUpdate: false }, 201);
      }
      if (path === "/api/ingest/review-jobs/claim") {
        if (!run) return reply({ claimed: false, reason: "not_found" });
        if (run.status === "running" && run.leaseToken === json.leaseToken) { run.lastHeartbeatAt = Date.now(); return reply({ claimed: true, resumed: true, runId: run.id, leaseToken: run.leaseToken, leaseEpoch: run.leaseEpoch }); }
        if (run.status === "running") return reply({ claimed: false, reason: "already_running" });
        if (run.status === "failed") return reply({ claimed: false, reason: "failed_requires_user_resume" });
        if (run.status === "retry_wait" && !dueAt(run)) return reply({ claimed: false, reason: "retry_wait", retryNotBefore: new Date(run.retryNotBefore!).toISOString() });
        lease(run);
        return reply({ claimed: true, resumed: true, runId: run.id, leaseToken: run.leaseToken, leaseEpoch: run.leaseEpoch });
      }
      if (path === "/api/ingest/review-jobs/claim-next") {
        for (const row of runs.values()) {
          const claimable = row.status === "queued" || row.status === "interrupted" || (row.status === "retry_wait" && dueAt(row));
          if (!claimable) continue;
          const kind = row.status === "retry_wait" ? "retry" : row.status === "interrupted" ? "interrupted" : "queued";
          lease(row);
          return reply({ claimed: true, kind, runId: row.id, leaseToken: row.leaseToken, leaseEpoch: row.leaseEpoch, run: { provider: row.provider, repositoryId: row.repositoryId, prNumber: row.prNumber, eventType: "git.pullrequest.updated", revision: row.revision, jobPayload: row.jobPayload, traceId: null } });
        }
        if (titleOp.state === "generated" && titleOp.claimToken === null) {
          titleOp.claimToken = "claim-" + crypto.randomUUID().slice(0, 6);
          return reply({ claimed: true, kind: "title", title: { titleOperationId: "t1", claimToken: titleOp.claimToken, resume: "apply", originalTitle: titleOp.original, generatedTitle: titleOp.generated, repositoryId: "repo1", prNumber: 42, run: { provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, eventType: "git.pullrequest.updated", revision: "head-1", jobPayload: {}, traceId: null } } });
        }
        return reply({ claimed: false, reason: "empty" });
      }
      if (path === "/api/ingest/review-jobs/bind") {
        if (!owned()) return reply({ bound: false, reason: "stale_ownership" }, 409);
        return reply({ bound: true, runId: run!.id, leaseToken: run!.leaseToken, leaseEpoch: run!.leaseEpoch });
      }
      if (path === "/api/ingest/review-jobs/renew") {
        if (behavior.renew === "reject") return reply({ owned: false, reason: "expired" });
        if (!owned()) return reply({ owned: false, reason: "stale" });
        run!.lastHeartbeatAt = Date.now();
        return reply({ owned: true });
      }
      if (path === "/api/ingest/review-jobs/publish-intent") {
        if (!owned()) return reply({ granted: false, reason: "stale_ownership" }, 409);
        if (run!.publishState === "published") return reply({ granted: false, reason: "already_published" }, 409);
        run!.publishState = "publishing";
        return reply({ granted: true });
      }
      if (path === "/api/ingest/review-jobs/publish-confirm") {
        if (!owned()) return reply({ confirmed: false }, 409);
        run!.publishState = "published";
        return reply({ confirmed: true });
      }
      if (path === "/api/ingest/review-jobs/publish-reset") { if (run) run.publishState = "none"; return reply({ reset: true }); }
      if (path === "/api/ingest/review-jobs/supersede") { if (!owned()) return reply({ superseded: false }, 409); run!.status = "superseded"; return reply({ superseded: true }); }
      if (path === "/api/ingest/review-jobs/finalize") {
        if (behavior.finalize === "conflict") return reply({ stale: true }, 409);
        if (!owned()) return reply({ stale: true }, 409);
        run!.status = json.status;
        run!.failureClass = json.failureClass ?? null;
        run!.retryNotBefore = json.status === "retry_wait" && json.retryNotBefore ? Date.parse(json.retryNotBefore) : null;
        finalized.push(json);
        return reply({ finalized: true, followUpRunId: null });
      }
      if (path === "/api/ingest/review-checkpoints" && req.method === "POST") {
        if (behavior.checkpoints === "fail_batches" && (json.checkpoints ?? []).length > 0) return reply({ error: "db down" }, 500);
        if (!owned()) return reply({ stale: true }, 409);
        for (const cp of json.checkpoints ?? []) checkpoints.set(`${cp.checkpointType}:${cp.batchIndex}`, cp);
        if (json.plan) plan = json.plan;
        for (const e of json.events ?? []) events.push(e);
        for (const id of json.attemptCheckpointed ?? []) { checkpointedAttempts.push(id); ledger.markCheckpointed(id); }
        return reply({ saved: (json.checkpoints ?? []).length });
      }
      if (path === "/api/ingest/review-checkpoints" && req.method === "GET") {
        return reply({ batches: [...checkpoints.values()].map((cp) => ({ ...cp, provider: "stub", model: null, usage: null })), plan });
      }
      if (path === "/api/ingest/review-events") {
        if (!owned()) return reply({ stale: true }, 409);
        for (const e of json.events ?? []) events.push(e);
        return reply({ appended: (json.events ?? []).length, duplicates: 0 });
      }
      if (path === "/api/ingest/reviews") return reply({ success: true }, 201);

      // ── durable AI attempts (backed by the shared ledger fake) ──
      if (path.startsWith("/api/ingest/review-ai/")) {
        if (!fenceOk()) return reply({ action: "stale_ownership", reason: "stale_ownership" }, 409);
        const step = path.split("/").pop();
        const settle = async () => {
          try {
            if (step === "begin") return reply(await ledger.begin({ identity: json.identity ?? null, provider: json.provider, model: json.model, clientKey: json.clientKey, allowContinuation: json.allowContinuation }));
            if (step === "chunks") { const r = await ledger.chunks(json.attemptId, json.chunks); return reply({ saved: true, ...r }); }
            if (step === "complete") { await ledger.complete({ attemptId: json.attemptId, text: json.text, finishReason: json.finishReason, httpStatus: json.httpStatus, durationMs: json.durationMs, usage: json.usage }); return reply({ saved: true }); }
            if (step === "fail") { const d = await ledger.fail({ attemptId: json.attemptId, failure: json.failure }); return reply({ recorded: true, ...d }); }
          } catch (error) {
            if (error instanceof LeaseLostError) return reply({ action: "stale_ownership", reason: "stale_ownership" }, 409);
            return reply({ error: String(error) }, 500);
          }
          return reply({ error: "unknown" }, 404);
        };
        void settle();
        return;
      }

      // ── once-per-PR title operation ──
      if (path === "/api/ingest/pr-title/begin") {
        if (run?.status !== "success") return reply({ proceed: false, reason: "review_not_successful", state: null, nextRetryAt: null });
        if (titleOp.state === "none") {
          titleOp.state = "generating"; titleOp.claimToken = "claim-" + crypto.randomUUID().slice(0, 6); titleOp.original = json.currentTitle ?? null;
          return reply({ proceed: true, titleOperationId: "t1", claimToken: titleOp.claimToken, resume: "generate", generatedTitle: null, originalTitle: titleOp.original });
        }
        return reply({ proceed: false, reason: titleOp.state, state: titleOp.state, nextRetryAt: null });
      }
      if (path === "/api/ingest/pr-title/generated") {
        if (json.claimToken !== titleOp.claimToken) return reply({ saved: false, reason: "stale_ownership" }, 409);
        titleOp.state = "generated"; titleOp.generated = json.title;
        if (json.attemptId) { ledger.markCheckpointed(json.attemptId); checkpointedAttempts.push(json.attemptId); }
        return reply({ saved: true, state: "generated" });
      }
      if (path === "/api/ingest/pr-title/outcome") {
        if (json.claimToken !== titleOp.claimToken) return reply({ recorded: false, reason: "stale_ownership" }, 409);
        titleOp.claimToken = null;
        if (json.outcome === "apply_failed") { titleOp.applyAttempts++; titleOp.state = "generated"; } else { titleOp.state = json.outcome; }
        titleOp.outcome = json.outcome;
        return reply({ recorded: true, state: titleOp.state, nextRetryAt: null });
      }
      reply({ error: "unknown" }, 404);
    });
  });

  return {
    server, runs, checkpoints, events, callLog, finalized, checkpointedAttempts, ledger, titleOp, behavior,
    async listen(): Promise<string> {
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      return `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    },
    close(): void { server.close(); server.closeAllConnections?.(); },
  };
}

// ── Scripted AI provider ────────────────────────────────────────────────────

type Scripted =
  | { kind: "review"; findings?: any[]; finishReason?: string }
  | { kind: "text"; text: string }
  | { kind: "http"; status: number }
  | { kind: "slow"; ms: number };

const realFetch = globalThis.fetch;
const providerRequests: Array<{ url: string; system: string }> = [];
let script: Scripted[] = [];

const planText = JSON.stringify({ groups: [{ fileIds: [0], relationship: "a" }, { fileIds: [1], relationship: "b" }] });

function sse(text: string, finishReason = "STOP"): Response {
  const encoder = new TextEncoder();
  const events = [
    { candidates: [{ content: { parts: [{ text: text.slice(0, Math.ceil(text.length / 2)) }] } }] },
    { candidates: [{ content: { parts: [{ text: text.slice(Math.ceil(text.length / 2)) }] }, finishReason }], usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5, totalTokenCount: 15 } },
  ];
  let index = 0;
  return new Response(new ReadableStream({
    pull(controller) {
      if (index >= events.length) { controller.close(); return; }
      controller.enqueue(encoder.encode(`data: ${JSON.stringify(events[index++])}\n\n`));
    },
  }), { status: 200, headers: { "content-type": "text/event-stream" } });
}

function installProvider(): void {
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input?.url ?? "";
    if (!url.includes("generativelanguage.googleapis.com")) return realFetch(input, init);
    const body = JSON.parse(init?.body ?? "{}");
    const system: string = body?.systemInstruction?.parts?.[0]?.text ?? "";
    providerRequests.push({ url, system });
    let step: Scripted | undefined = script.shift();
    if (!step) {
      step = system.includes("relationship planner") ? { kind: "text", text: planText } : { kind: "review" };
    }
    if (step.kind === "http") return new Response(JSON.stringify({ error: { code: step.status, message: "boom" } }), { status: step.status });
    if (step.kind === "slow") {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(resolve, step!.kind === "slow" ? step!.ms : 0);
        init?.signal?.addEventListener("abort", () => { clearTimeout(timer); reject(init.signal.reason); });
      });
      return sse(JSON.stringify({ summary: "s", verdict: "comment", findings: [] }));
    }
    if (step.kind === "text") return sse(step.text);
    return sse(JSON.stringify({ summary: "s", verdict: "comment", findings: step.findings ?? [] }), step.finishReason ?? "STOP");
  }) as typeof fetch;
}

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
const smallDiff = () => [
  `diff --git a/features/alpha/file.ts b/features/alpha/file.ts`, `--- a/features/alpha/file.ts`, `+++ b/features/alpha/file.ts`,
  `@@ -0,0 +1,1 @@`, `+export const alpha = 1;`,
].join("\n");

function stubAdapter(diff: string, overrides: any = {}): ProviderReviewAdapter {
  return {
    async fetchCurrentRefs() { return { headSha: "head-1", baseSha: "base-1" }; },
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
  return { spec: { provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, headSha, eventType: "git.pullrequest.updated", traceId: null, jobPayload: { title: "Test PR" } }, runId: data.runId };
}

/** One cron tick: claim-next → run the claimed work to completion. */
async function cronTick(adapterFactory: () => ProviderReviewAdapter): Promise<Awaited<ReturnType<typeof dispatcher.dispatchNextWorkerJob>>> {
  let work: (() => Promise<void>) | undefined;
  const result = await dispatcher.dispatchNextWorkerJob((w) => { work = w; }, { adapterFactory });
  if (work) await work();
  return result;
}

let cp: ReturnType<typeof createFakeControlPlane>;
beforeEach(async () => {
  providerRequests.length = 0;
  script = [];
  process.env.REVIEW_TIME_BUDGET_MS = "240000";
  cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installProvider();
});
afterEach(() => {
  globalThis.fetch = realFetch;
  cp.close();
});

const reviewRequests = () => providerRequests.filter((r) => !r.system.includes("relationship planner") && !r.system.includes("pull request titles"));

// ── Scenarios ───────────────────────────────────────────────────────────────

test("success flow: finalize(success) happens BEFORE the report; every attempt is checkpointed; 3 requests", async () => {
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(twoBatchDiff()), runId });

  assert.equal(outcome.status, "success");
  assert.equal(cp.runs.get(runId)!.status, "success");
  assert.equal(providerRequests.length, 3, "planning + 2 batches");
  const finalizeAt = cp.callLog.indexOf("review-jobs/finalize");
  const reportAt = cp.callLog.indexOf("reviews");
  assert.ok(finalizeAt >= 0 && reportAt > finalizeAt, "finalize must precede the structured report");
  assert.equal(cp.checkpointedAttempts.length, 3, "plan + both batches mark their attempt checkpointed");
  assert.equal(cp.finalized.at(-1)?.status, "success");
  assert.ok(cp.events.some((e) => e.event === "batch_completed" && e.batchIndex === 1));
});

test("retryable failure parks the run in retry_wait; cron resumes it later with ZERO re-burn", async () => {
  script = [{ kind: "text", text: planText }, { kind: "review" }, { kind: "http", status: 503 }];
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(twoBatchDiff()), runId });

  assert.equal(outcome.status, "retry_wait");
  const parked = cp.finalized.at(-1);
  assert.equal(parked.status, "retry_wait");
  assert.ok(Date.parse(parked.retryNotBefore) >= cp.ledger.now + 30_000, "first backoff is 30s");
  assert.equal(providerRequests.length, 3);

  // Too early: nothing is claimable, no request is made.
  cp.ledger.advance(5_000);
  const early = await cronTick(() => stubAdapter(twoBatchDiff()));
  assert.equal(early.claimed, false);
  assert.equal(providerRequests.length, 3);

  // Due: the run resumes; plan + batch 1 come from checkpoints (zero requests).
  cp.ledger.advance(60_000);
  const resumed = await cronTick(() => stubAdapter(twoBatchDiff()));
  assert.equal(resumed.claimed, true);
  assert.equal(resumed.claimedKind, "retry");
  assert.equal(cp.runs.get(runId)!.status, "success");
  assert.equal(providerRequests.length, 4, "only the failed batch is requested again");
});

test("permanent failure (HTTP 401): one request, run failed/permanent, never reclaimed", async () => {
  script = [{ kind: "text", text: planText }, { kind: "review" }, { kind: "http", status: 401 }];
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(twoBatchDiff()), runId });
  assert.equal(outcome.status, "failed");
  assert.equal(cp.finalized.at(-1).status, "failed");
  assert.equal(cp.finalized.at(-1).failureClass, "permanent");
  assert.equal(providerRequests.length, 3);
  cp.ledger.advance(3_600_000);
  const tick = await cronTick(() => stubAdapter(twoBatchDiff()));
  assert.equal(tick.claimed, false);
  assert.equal(providerRequests.length, 3);
});

test("six failed attempts exhaust the budget: exactly 6 requests for the operation, then failed/transient", async () => {
  script = [{ kind: "text", text: planText }, ...Array.from({ length: 12 }, () => ({ kind: "http" as const, status: 503 }))];
  const { spec, runId } = await seedJob();
  await runReviewJob({ spec, adapter: stubAdapter(twoBatchDiff()), runId });
  for (let tick = 0; tick < 8; tick++) {
    cp.ledger.advance(16 * 60_000);
    await cronTick(() => stubAdapter(twoBatchDiff()));
  }
  assert.equal(reviewRequests().length, 6, "1 initial attempt + 5 retries");
  assert.equal(providerRequests.length, 7, "planning + 6 review attempts");
  assert.equal(cp.runs.get(runId)!.status, "failed");
  assert.equal(cp.runs.get(runId)!.failureClass, "transient");
});

test("checkpoint-write failure: the saved response is reused on resume with ZERO new requests", async () => {
  const { spec, runId } = await seedJob();
  cp.behavior.checkpoints = "fail_batches";
  const first = await runReviewJob({ spec, adapter: stubAdapter(twoBatchDiff()), runId });
  assert.equal(first.status, "interrupted");
  assert.equal(providerRequests.length, 2, "planning + batch 1 (its checkpoint could not be written)");

  cp.behavior.checkpoints = "ok";
  const resumed = await cronTick(() => stubAdapter(twoBatchDiff()));
  assert.equal(resumed.claimed, true);
  assert.equal(cp.runs.get(runId)!.status, "success");
  assert.equal(providerRequests.length, 3, "batch 1 was served from its saved response; only batch 2 is new");
});

test("deadline: not enough invocation time left → interrupted, no attempt begun, no request", async () => {
  process.env.REVIEW_TIME_BUDGET_MS = "30000"; // < the 60s minimum attempt window
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(smallDiff()), runId });
  assert.equal(outcome.status, "interrupted");
  assert.equal(providerRequests.length, 0);
  assert.equal(cp.ledger.calls.length, 0);
  assert.equal(cp.finalized.at(-1).status, "interrupted");
});

test("lease loss aborts the in-flight AI call and nothing is finalized with a dead lease", async () => {
  script = [{ kind: "slow", ms: 5_000 }];
  cp.behavior.renew = "reject";
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(smallDiff()), runId });
  assert.equal(outcome.status, "interrupted");
  assert.equal(outcome.reason, "lease_lost");
  assert.equal(cp.finalized.length, 0);
  assert.ok(!cp.ledger.calls.some((c) => c.kind === "fail"), "a lease loss is not a provider failure");
});

test("finalize not acknowledged: the run stays resumable and no report is sent", async () => {
  cp.behavior.finalize = "conflict";
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: stubAdapter(smallDiff()), runId });
  assert.equal(outcome.status, "interrupted");
  assert.equal(outcome.reason, "finalize_not_acknowledged");
  assert.ok(!cp.callLog.includes("reviews"));
});

test("forced interruption resumes from checkpoints without re-spending tokens", async () => {
  process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH = "1";
  const { spec, runId } = await seedJob();
  const first = await runReviewJob({ spec, adapter: stubAdapter(twoBatchDiff()), runId });
  delete process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH;
  assert.equal(first.status, "interrupted");
  assert.equal(providerRequests.length, 2);
  await cronTick(() => stubAdapter(twoBatchDiff()));
  assert.equal(cp.runs.get(runId)!.status, "success");
  assert.equal(providerRequests.length, 3, "batch 1 and the plan were never re-requested");
});

// ── Worker endpoint ─────────────────────────────────────────────────────────

const authed = (extra: Record<string, string> = {}) => ({ headers: { get: (name: string) => ({ authorization: "Bearer cron-secret", ...extra } as Record<string, string>)[name.toLowerCase()] ?? null } });

test("worker endpoint: control-plane outages are non-2xx, never an empty queue", async () => {
  const schedule = () => {};
  const unauthorized = await dispatcher.handleWorkerRequest({ headers: { get: () => null } }, schedule);
  assert.equal(unauthorized.status, 401);

  const outage = await dispatcher.handleWorkerRequest(authed(), schedule, { claim: async () => ({ claimed: false, reason: "control_plane_unreachable", failure: { status: null, reason: "control_plane_unreachable" } }) });
  assert.equal(outage.status, 502);
  assert.equal(outage.body.ok, false);

  const misconfigured = await dispatcher.handleWorkerRequest(authed(), schedule, { claim: async () => ({ claimed: false, reason: "not_configured", failure: { status: null, reason: "not_configured" } }) });
  assert.equal(misconfigured.status, 500);

  const server5xx = await dispatcher.handleWorkerRequest(authed(), schedule, { claim: async () => ({ claimed: false, reason: "http_503", failure: { status: 503, reason: "control_plane_http_503" } }) });
  assert.equal(server5xx.status, 502);

  const empty = await dispatcher.handleWorkerRequest(authed(), schedule, { claim: async () => ({ claimed: false, reason: "empty" }) });
  assert.equal(empty.status, 200);
  assert.equal(empty.body.claimed, false);

  const inactive = await dispatcher.handleWorkerRequest(authed(), schedule, { claim: async () => ({ claimed: false, reason: "project_inactive" }) });
  assert.equal(inactive.status, 200);
  assert.equal(inactive.body.reason, "project_inactive");
});

test("worker endpoint: probe authenticates without claiming any work", async () => {
  let claimed = 0;
  const probe = await dispatcher.handleWorkerRequest(authed({ "x-codrevia-probe": "1" }), () => {}, { claim: async () => { claimed++; return { claimed: false }; } });
  assert.equal(probe.status, 200);
  assert.equal(probe.body.probe, true);
  assert.equal(claimed, 0);
  const wrong = await dispatcher.handleWorkerRequest({ headers: { get: (n: string) => (n.toLowerCase() === "authorization" ? "Bearer nope" : n === "x-codrevia-probe" ? "1" : null) } }, () => {});
  assert.equal(wrong.status, 401);
});

test("worker endpoint reports what it claimed (claimedKind) and keeps the fast ack", async () => {
  const { spec, runId } = await seedJob();
  const scheduled: Array<() => Promise<void>> = [];
  const response = await dispatcher.handleWorkerRequest(authed(), (w) => { scheduled.push(w); }, { adapterFactory: () => stubAdapter(smallDiff()) });
  assert.equal(response.status, 200);
  assert.equal(response.body.claimed, true);
  assert.equal(response.body.claimedKind, "queued");
  assert.equal(response.body.runId, runId);
  assert.equal(scheduled.length, 1);
  await scheduled[0]();
  assert.equal(cp.runs.get(runId)!.status, "success");
  void spec;
});

test("stale-revision fix: a canonical revision FINGERPRINT is never compared with the provider head", async () => {
  const fingerprint = "a".repeat(64);
  const specs: ReviewJobSpec[] = [];
  const claim = (run: any) => async () => ({ claimed: true, kind: "recovery" as const, runId: "r1", leaseToken: "t", leaseEpoch: 1, run });
  const base = { provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, eventType: "x", traceId: null };
  for (const run of [
    { ...base, revision: fingerprint, jobPayload: {} },
    { ...base, revision: fingerprint, jobPayload: { provisionalRevision: "c".repeat(40) } },
    { ...base, revision: "d".repeat(40), jobPayload: {} },
  ]) {
    let work: (() => Promise<void>) | undefined;
    await dispatcher.dispatchNextWorkerJob((w) => { work = w; }, { claim: claim(run), adapterFactory: (s) => { specs.push(s); return stubAdapter(smallDiff()); } });
    await work?.().catch(() => undefined);
  }
  assert.deepEqual(specs.map((s) => s.headSha), ["", "c".repeat(40), "d".repeat(40)]);
});

// ── PR title: exactly once ──────────────────────────────────────────────────

function titleAdapter(order: string[], overrides: { current?: () => string; applyFails?: boolean } = {}) {
  const calls = { applied: [] as string[] };
  const adapter = stubAdapter(smallDiff(), {
    title: {
      async fetchCurrentTitle() { return overrides.current ? overrides.current() : "Original title"; },
      async listChangedFiles() { return ["/src/a.ts", "/src/b.ts"]; },
      async applyTitle(title: string) {
        order.push("provider:apply");
        if (overrides.applyFails) throw new Error("ADO PATCH → 500");
        calls.applied.push(title);
      },
    },
  });
  return { adapter, calls };
}

test("PR title: generated once after the first success, persisted BEFORE the provider update, never again", async () => {
  const order: string[] = [];
  const originalPush = cp.callLog.push.bind(cp.callLog);
  cp.callLog.push = (...items: string[]) => { order.push(...items); return originalPush(...items); };
  script = [{ kind: "review" }, { kind: "text", text: "feat: add alpha constant" }];
  const first = titleAdapter(order);
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: first.adapter, runId });

  assert.equal(outcome.status, "success");
  assert.equal(providerRequests.length, 2, "one review request + exactly one title request");
  assert.deepEqual(first.calls.applied, ["feat: add alpha constant"]);
  assert.equal(cp.titleOp.outcome, "applied");
  assert.ok(order.indexOf("pr-title/generated") < order.indexOf("provider:apply"), "the title is stored before the provider is touched");
  assert.ok(order.indexOf("review-jobs/finalize") < order.indexOf("pr-title/begin"), "title starts only after the review is finalized");

  // A later run of the same PR (new push, rerun, retry) never titles again.
  script = [{ kind: "review" }];
  const second = titleAdapter(order);
  second.adapter.fetchCurrentRefs = async () => ({ headSha: "head-2", baseSha: "base-1" });
  const again = await seedJob("head-2");
  const secondOutcome = await runReviewJob({ spec: again.spec, adapter: second.adapter, runId: again.runId });
  assert.equal(secondOutcome.status, "success");
  assert.equal(providerRequests.length, 2, "same content reuses the checkpoint (no review request) and never titles again");
  assert.deepEqual(second.calls.applied, []);
});

test("PR title: a provider failure is retried from the PERSISTED title — no second AI generation", async () => {
  const order: string[] = [];
  script = [{ kind: "review" }, { kind: "text", text: "fix: handle empty input" }];
  const failing = titleAdapter(order, { applyFails: true });
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: failing.adapter, runId });
  assert.equal(outcome.status, "success", "a title failure never changes the review result");
  assert.equal(cp.titleOp.state, "generated");
  assert.equal(cp.titleOp.applyAttempts, 1);
  assert.equal(providerRequests.length, 2);

  const retry = titleAdapter(order);
  const tick = await cronTick(() => retry.adapter);
  assert.equal(tick.claimedKind, "title");
  assert.deepEqual(retry.calls.applied, ["fix: handle empty input"]);
  assert.equal(providerRequests.length, 2, "apply retry makes ZERO new AI requests");
  assert.equal(cp.titleOp.outcome, "applied");
});

test("PR title: never overwrites a title the author changed meanwhile", async () => {
  const order: string[] = [];
  let reads = 0;
  script = [{ kind: "review" }, { kind: "text", text: "docs: update readme" }];
  const adapter = titleAdapter(order, { current: () => (reads++ === 0 ? "Original title" : "Author edited this") });
  const { spec, runId } = await seedJob();
  const outcome = await runReviewJob({ spec, adapter: adapter.adapter, runId });
  assert.equal(outcome.status, "success");
  assert.equal(cp.titleOp.outcome, "skipped_user_modified");
  assert.deepEqual(adapter.calls.applied, []);
});

test("regression guard: buildDiff no longer generates titles (the old per-run Gemini call is gone)", () => {
  const source = fs.readFileSync(new URL("../src/lib/review-jobs/azure-job.ts", import.meta.url), "utf8");
  assert.ok(!source.includes("autoTitle"));
  assert.ok(!source.includes("generativelanguage.googleapis.com"));
  assert.ok(!source.includes("withGeminiModel"));
});
