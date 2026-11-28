// tests/review-jobs.test.ts
/**
 * Integration tests for the durable review-job runner against an in-process
 * fake Control Plane (mirroring the ingest contract's fencing conditions) and
 * a scripted fake Gemini API. No real network — V5.1 §6 scenarios:
 * resume after forced interruption (zero re-burn), JSON rejection diagnostics
 * + corrective retry, lease-loss stop, publish-intent confirmation.
 */
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import crypto from "node:crypto";

// Test-tuned timings BEFORE importing the runner (module-level constants).
process.env.REVIEW_LEASE_RENEW_INTERVAL_MS = "100";
process.env.REVIEW_TIME_BUDGET_MS = "120000";
process.env.RECONCILE_RECHECK_DELAY_MS = "20";
process.env.RECONCILE_MAX_ROUNDS = "2";
process.env.REVIEW_JSON_RETRY_MAX = "3";
process.env.REVIEW_PUBLISH_ATTEMPTS_MAX = "3";
process.env.PLATFORM_URL = "http://127.0.0.1:0"; // replaced per-server below
process.env.PROJECT_ID = "proj1";
process.env.WEBHOOK_SECRET = "s3cret";
process.env.GEMINI_API_KEY = "fake-key";

const runnerModule = await import("../src/lib/review-jobs/runner.ts");
const runReviewJob = runnerModule.runReviewJob;
type ReviewJobSpec = Parameters<typeof runReviewJob>[0]["spec"];
type ProviderReviewAdapter = Parameters<typeof runReviewJob>[0]["adapter"];
const { buildReviewMarker, computeRevisionFingerprint } = await import("../src/lib/reviewer-core/review-checkpoints.ts");

// ── Fake Control Plane ──────────────────────────────────────────────────────

type RunRow = {
  id: string; status: string; failureClass?: string | null; leaseToken?: string | null;
  leaseEpoch: number; lastHeartbeatAt: number; publishState: string; publishAttempts: number;
  errorMsg?: string | null; externalEventId?: string | null; pendingUpdateAt?: number | null;
};
type Checkpoint = { checkpointType: string; batchIndex: number; batchCount: number; payload: any };

function createFakeControlPlane() {
  const runs = new Map<string, RunRow>();
  const checkpoints = new Map<string, Checkpoint>();
  const plan = { value: null as null | { groups: unknown[]; batchFileIds: number[][]; source: string } };
  const jsonAttempts = new Map<string, number>();
  const events: any[] = [];
  const finalized: any[] = [];
  let renewBehavior: "grant" | "reject" = "grant";
  let publishedMarkerSeen = false;

  const server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => { body += chunk; });
    req.on("end", () => {
      const json = body ? JSON.parse(body) : {};
      const reply = (payload: any, status = 200) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(payload));
      };
      const path = req.url?.split("?")[0] ?? "";
      const run = (json.runId ? runs.get(json.runId) : undefined) as RunRow | undefined;
      const owned = (row?: RunRow) => {
        if (!row) return false;
        if (row.status !== "running") return false;
        if (row.leaseToken !== json.leaseToken || row.leaseEpoch !== json.leaseEpoch) return false;
        if (Date.now() - row.lastHeartbeatAt > 300_000) return false;
        return true;
      };

      if (path === "/api/ingest/review-jobs/register") {
        const runId = "run-" + crypto.randomUUID().slice(0, 8);
        runs.set(runId, { id: runId, status: "queued", leaseEpoch: 0, lastHeartbeatAt: 0, publishState: "none", publishAttempts: 0 });
        return reply({ queued: true, runId, existed: false, pendingUpdate: false }, 201);
      }
      if (path === "/api/ingest/review-jobs/claim") {
        if (!run) return reply({ claimed: false, reason: "not_found" });
        if (run.status === "running" && run.leaseToken === json.leaseToken) {
          // Idempotent re-claim.
          run.lastHeartbeatAt = Date.now();
          return reply({ claimed: true, resumed: true, runId: run.id, leaseToken: run.leaseToken, leaseEpoch: run.leaseEpoch, leaseTtlMs: 300000 });
        }
        if (run.status === "running" && Date.now() - run.lastHeartbeatAt < 300_000) {
          return reply({ claimed: false, reason: "already_running" });
        }
        run.status = "running";
        run.leaseToken = "lease-" + crypto.randomUUID().slice(0, 8);
        run.leaseEpoch += 1;
        run.lastHeartbeatAt = Date.now();
        return reply({ claimed: true, resumed: run.status !== "queued", runId: run.id, leaseToken: run.leaseToken, leaseEpoch: run.leaseEpoch, leaseTtlMs: 300000 });
      }
      if (path === "/api/ingest/review-jobs/renew") {
        if (renewBehavior === "reject") return reply({ owned: false, reason: "expired" });
        if (!owned(run)) return reply({ owned: false, reason: "stale" });
        run.lastHeartbeatAt = Date.now();
        return reply({ owned: true, leaseTtlMs: 300000 });
      }
      if (path === "/api/ingest/review-jobs/publish-intent") {
        if (!owned(run)) return reply({ granted: false, reason: "stale_ownership" }, 409);
        if (run.publishState === "published") return reply({ granted: false, reason: "already_published" }, 409);
        run.publishState = "publishing";
        run.publishAttempts += 1;
        return reply({ granted: true });
      }
      if (path === "/api/ingest/review-jobs/publish-confirm") {
        if (run && run.status === "running" && run.leaseToken !== json.leaseToken) return reply({ confirmed: false, reason: "state_changed" }, 409);
        if (run) run.publishState = "published";
        return reply({ confirmed: true });
      }
      if (path === "/api/ingest/review-jobs/publish-reset") {
        if (!owned(run)) return reply({ reset: false, reason: "stale_ownership" }, 409);
        run.publishState = "none";
        return reply({ reset: true });
      }
      if (path === "/api/ingest/review-jobs/supersede") {
        if (!owned(run)) return reply({ superseded: false }, 409);
        run.status = "superseded";
        return reply({ superseded: true });
      }
      if (path === "/api/ingest/review-jobs/finalize") {
        if (!owned(run)) return reply({ stale: true }, 409);
        run.status = json.status;
        run.failureClass = json.failureClass ?? null;
        finalized.push(json);
        return reply({ finalized: true, followUpRunId: null });
      }
      if (path === "/api/ingest/review-checkpoints" && req.method === "POST") {
        if (!owned(run)) return reply({ stale: true }, 409);
        for (const cp of json.checkpoints ?? []) {
          checkpoints.set(`${cp.checkpointType}:${cp.batchIndex}`, cp);
          if (cp.checkpointType === "batch") plan.value = plan.value ?? { groups: [], batchFileIds: [], source: "deterministic" };
        }
        if (json.plan) plan.value = json.plan;
        for (const rej of json.jsonRejections ?? []) {
          const key = `${rej.phase}:${rej.batchIndex}`;
          jsonAttempts.set(key, (jsonAttempts.get(key) ?? 0) + 1);
        }
        return reply({ saved: (json.checkpoints ?? []).length });
      }
      if (path === "/api/ingest/review-checkpoints" && req.method === "GET") {
        return reply({
          batches: [...checkpoints.values()].map((cp) => ({ ...cp, provider: "stub", model: null, usage: null })),
          jsonAttempts: [...jsonAttempts.entries()].map(([key, attempts]) => ({
            batchIndex: Number(key.split(":")[1]), phase: key.split(":")[0], attempts,
          })),
          plan: plan.value,
        });
      }
      if (path === "/api/ingest/review-events") {
        if (!owned(run)) return reply({ stale: true }, 409);
        events.push(...(json.events ?? []));
        return reply({ appended: (json.events ?? []).length });
      }
      if (path === "/api/ingest/reviews") {
        return reply({ success: true, runId: "structured" }, 201);
      }
      reply({ error: "unknown" }, 404);
    });
  });

  return {
    server,
    runs, checkpoints, jsonAttempts, events, finalized,
    plan,
    setRenewBehavior(value: "grant" | "reject") { renewBehavior = value; },
    setPublishedMarkerSeen(value: boolean) { publishedMarkerSeen = value; },
    isPublishedMarkerSeen() { return publishedMarkerSeen; },
    async listen(): Promise<string> {
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      const address = server.address() as { port: number };
      return `http://127.0.0.1:${address.port}`;
    },
    close(): void { server.close(); },
  };
}

// ── Fake Gemini (scripted responses) ────────────────────────────────────────

const geminiCalls: Array<{ promptChars: number }> = [];
let geminiScript: Array<{ match: (body: any) => boolean; respond: () => any }> = [];
const realFetch = globalThis.fetch;

function scriptGemini(entries: typeof geminiScript): void {
  geminiScript = entries;
}

function installFetchInterceptor(): void {
  globalThis.fetch = (async (input: any, init?: any) => {
    const url = typeof input === "string" ? input : input?.url ?? "";
    if (url.includes("generativelanguage.googleapis.com")) {
      geminiCalls.push({ promptChars: JSON.stringify(init?.body ?? "{}").length });
      // Sequential consumption: entry N is served to call N; the last entry
      // repeats when the script is exhausted.
      const entry = geminiScript.shift();
      const payload = entry ? entry.respond() : {};
      return new Response(JSON.stringify(payload), { status: 200, headers: { "content-type": "application/json" } });
    }
    return realFetch(input, init);
  }) as typeof fetch;
}

const reviewJson = (findings: any[] = [], verdict = "comment") => ({
  candidates: [{ content: { parts: [{ text: JSON.stringify({ summary: "batch summary", verdict, prTitle: "fix(scope): change", findings }) }] }, finishReason: "STOP" }],
  usageMetadata: { promptTokenCount: 100, candidatesTokenCount: 10, thoughtsTokenCount: 5, totalTokenCount: 115 },
});

// ── Stub adapter ────────────────────────────────────────────────────────────

function bigDiff(): string {
  // Two different scopes, each > 60K chars → two fallback groups → two
  // batches under the 120K batch budget.
  const pad = "// " + "x".repeat(64_000) + "\n";
  return [
    `diff --git a/features/alpha/file.ts b/features/alpha/file.ts`,
    `--- a/features/alpha/file.ts`,
    `+++ b/features/alpha/file.ts`,
    `@@ -0,0 +1,2 @@`,
    `+export const alpha = 1;`,
    pad,
    `diff --git a/features/beta/file.ts b/features/beta/file.ts`,
    `--- a/features/beta/file.ts`,
    `+++ b/features/beta/file.ts`,
    `@@ -0,0 +1,2 @@`,
    `+export const beta = 1;`,
    pad,
  ].join("\n");
}

function createStubAdapter(spec: ReviewJobSpec, diff: string, overrides: Partial<ProviderReviewAdapter> = {}): ProviderReviewAdapter {
  let publishCalls = 0;
  return {
    async fetchCurrentRefs() { return { headSha: spec.headSha, baseSha: "base-1" }; },
    async buildDiff() { return { diff }; },
    async fetchPrMetadata() { return { title: spec.jobPayload?.title as string ?? "PR", user: "tester", body: null }; },
    async publishToProvider() { publishCalls++; return { source: "stub", publishCalls }; },
    async findPublishedMarker() { return { found: false }; },
    renderComment: (f: any) => `comment:${f.title}`,
    ...overrides,
  };
}

async function makeSpecAndRunId(cp: ReturnType<typeof createFakeControlPlane>, headSha = "head-1"): Promise<{ spec: ReviewJobSpec; runId: string }> {
  const registered = await realFetch(`${process.env.PLATFORM_URL}/api/ingest/review-jobs/register`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-project-id": "proj1", authorization: "Bearer s3cret" },
    body: JSON.stringify({ provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, provisionalRevision: headSha, eventType: "git.pullrequest.updated" }),
  });
  const data = await registered.json();
  const spec: ReviewJobSpec = {
    provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, headSha,
    eventType: "git.pullrequest.updated", traceId: "trace-1", jobPayload: { title: "Test PR" },
  };
  return { spec, runId: data.runId };
}

beforeEach(() => {
  geminiCalls.length = 0;
  geminiScript = [];
});

test("full success: single run completes with intent→publish→confirm→finalize", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  scriptGemini([
    { match: () => true, respond: () => reviewJson([{ file: "features/alpha/file.ts", line: 1, title: "t1", severity: "low", category: "style", explanation: "e" }]) },
    { match: () => true, respond: () => reviewJson([{ file: "features/alpha/file.ts", line: 1, title: "t2", severity: "low", category: "style", explanation: "e" }]) },
    { match: () => true, respond: () => reviewJson([{ file: "features/beta/file.ts", line: 1, title: "t3", severity: "info", category: "style", explanation: "e" }]) },
  ]);

  const { spec, runId } = await makeSpecAndRunId(cp);
  const diff = bigDiff();
  const outcome = await runReviewJob({ spec, adapter: createStubAdapter(spec, diff), runId });

  assert.equal(outcome.status, "success");
  const run = cp.runs.get(runId)!;
  assert.equal(run.status, "success");
  assert.equal(run.publishState, "published");
  // Two batches → planning attempt (falls back deterministically on the
  // scripted non-group response) + two review calls.
  assert.equal(geminiCalls.length, 3, `expected 3 gemini calls, got ${geminiCalls.length}`);
  assert.equal(cp.finalized.at(-1)?.status, "success");
  cp.close();
});

test("resume: forced interruption after batch 1 → second run reuses the checkpoint (no re-burn)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH = "1";
  scriptGemini([
    { match: () => true, respond: () => reviewJson() },
    { match: () => true, respond: () => reviewJson() },
    { match: () => true, respond: () => reviewJson() },
  ]);

  const { spec, runId } = await makeSpecAndRunId(cp);
  const diff = bigDiff();

  const first = await runReviewJob({ spec, adapter: createStubAdapter(spec, diff), runId });
  assert.equal(first.status, "interrupted");
  const runAfterFirst = cp.runs.get(runId)!;
  assert.equal(runAfterFirst.status, "interrupted");
  assert.ok(cp.checkpoints.has("batch:1"), "batch 1 checkpoint saved");
  assert.equal(geminiCalls.length, 2, "planning + batch 1 only");

  // Second run: same identity → batch 1 restored, batch 2 executes, publish
  // completes. (The forced-interrupt hook is disabled first.)
  delete process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH;
  const geminiCallsBefore = geminiCalls.length;
  const second = await runReviewJob({ spec, adapter: createStubAdapter(spec, diff), runId });
  assert.equal(second.status, "success");
  assert.equal(geminiCalls.length - geminiCallsBefore, 1, "only batch 2 executed in the resumed run");
  const runAfterSecond = cp.runs.get(runId)!;
  assert.equal(runAfterSecond.status, "success");
  delete process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH;
  cp.close();
});

test("json_rejected: diagnostics event, ledger increment, corrective retry succeeds", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  // Single-batch diff (small) → 1 review call.
  const smallDiff = [
    `diff --git a/features/alpha/file.ts b/features/alpha/file.ts`,
    `--- a/features/alpha/file.ts`,
    `+++ b/features/alpha/file.ts`,
    `@@ -0,0 +1,1 @@`,
    `+export const alpha = 1;`,
  ].join("\n");
  scriptGemini([
    { match: () => true, respond: () => reviewJson("not-an-array" as unknown as any[]) }, // rejected
    { match: () => true, respond: () => reviewJson([{ file: "features/alpha/file.ts", line: 1, title: "t", severity: "low", category: "style", explanation: "e" }]) },
  ]);

  const { spec, runId } = await makeSpecAndRunId(cp);
  const outcome = await runReviewJob({ spec, adapter: createStubAdapter(spec, smallDiff), runId });
  assert.equal(outcome.status, "success");
  const rejected = cp.events.find((e) => e.event === "json_rejected");
  assert.ok(rejected, "json_rejected event recorded");
  assert.match(rejected.detail, /findingsType=string/);
  assert.equal(geminiCalls.length, 2, "initial + corrective retry");
  assert.equal(cp.jsonAttempts.get("review:1"), 1, "ledger incremented once");
  cp.close();
});

test("lease loss: rejected renewals stop the worker before publish", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  cp.setRenewBehavior("reject");
  installFetchInterceptor();
  scriptGemini([{ match: () => true, respond: () => reviewJson() }]);

  const { spec, runId } = await makeSpecAndRunId(cp);
  const smallDiff = [
    `diff --git a/features/alpha/file.ts b/features/alpha/file.ts`,
    `--- a/features/alpha/file.ts`,
    `+++ b/features/alpha/file.ts`,
    `@@ -0,0 +1,1 @@`,
    `+export const alpha = 1;`,
  ].join("\n");
  const outcome = await runReviewJob({ spec, adapter: createStubAdapter(spec, smallDiff), runId });
  assert.equal(outcome.status, "interrupted");
  assert.equal(outcome.reason, "lease_lost");
  const run = cp.runs.get(runId)!;
  assert.notEqual(run.status, "success", "stale worker must not finalize success");
  cp.close();
});

test("uncertain publish: reconciliation finds the late-landing marker (confirm, not duplicate)", async () => {
  const cp = createFakeControlPlane();
  process.env.PLATFORM_URL = await cp.listen();
  installFetchInterceptor();
  scriptGemini([{ match: () => true, respond: () => reviewJson() }]);

  const { spec, runId } = await makeSpecAndRunId(cp);
  const smallDiff = [
    `diff --git a/features/alpha/file.ts b/features/alpha/file.ts`,
    `--- a/features/alpha/file.ts`,
    `+++ b/features/alpha/file.ts`,
    `@@ -0,0 +1,1 @@`,
    `+export const alpha = 1;`,
  ].join("\n");
  const revisionFingerprint = computeRevisionFingerprint({ provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, diff: smallDiff });

  // Publish attempt 1: provider call "succeeds" server-side but the response
  // is lost (simulated by throw) → uncertain outcome.
  let publishAttempts = 0;
  const adapter = createStubAdapter(spec, smallDiff, {
    async publishToProvider() {
      publishAttempts++;
      if (publishAttempts === 1) throw new Error("connection reset before response");
      return { source: "stub", attempt: publishAttempts };
    },
    async findPublishedMarker() {
      // The provider DID create the review — it shows up from pass 2 onward.
      return { found: publishAttempts >= 1, ref: { source: "stub" } };
    },
  });

  const identity = { provider: "AZURE_DEVOPS", repositoryId: "repo1", prNumber: 42, revisionFingerprint };
  const marker = buildReviewMarker({ ...identity, configHash: "cfg" });
  void marker;

  const outcome = await runReviewJob({ spec, adapter, runId });
  assert.equal(outcome.status, "success", `reconciliation must confirm the landed review, got ${outcome.status} (${outcome.reason})`);
  // The uncertain attempt LANDED server-side: reconciliation proves it by
  // marker and confirms — no duplicate republish (V5.1 §1 protocol).
  assert.equal(publishAttempts, 1, "reconciliation confirms without republishing");
  const run = cp.runs.get(runId)!;
  assert.equal(run.status, "success");
  cp.close();
});
