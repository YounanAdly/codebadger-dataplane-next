// src/lib/review-jobs/runner.ts
/**
 * Review job orchestration — the durable lifecycle shared by the webhook
 * `after()` path and the cron worker:
 *
 *   claim (canonical dedup + sibling supersede) → lease renewal loop
 *   → review (batch checkpoints, write-as-you-go) → mandatory renewal gate
 *   → freshness gate → publish intent (T1) → provider publish (marker
 *   idempotent) → publish-confirm (T2) → structured report → finalize.
 *
 * Every exit path finalizes the run (success/failed/interrupted/superseded)
 * while its lease is still valid; a lost lease means the cron worker re-claims
 * and resumes from checkpoints instead.
 */
import { createHash } from "node:crypto";
import { buildReviewMarker, computeRevisionFingerprint, InterruptedError, LeaseLostError, type ReviewRunHooks, type ReviewEvent } from "../reviewer-core/review-checkpoints.ts";
import { executeReview, type ReviewResult } from "../reviewer-core/ai-review.ts";
import type { ProjectRuleFile } from "../reviewer-core/project-rules.ts";
import { diffStats, telemetryFindings } from "../review-telemetry.ts";
import {
  bindReviewJob,
  claimReviewJob,
  acquirePublishIntent,
  appendCriticalReviewEvent,
  confirmPublish,
  resetPublish,
  createReviewTelemetrySink,
  finalizeReviewRun,
  loadReviewCheckpoints,
  renewLease,
  saveReviewCheckpoints,
  supersedeRun,
  registerReviewJob,
  type CanonicalIdentityPayload,
  type ReviewJobProvider,
} from "../control-plane.ts";

const RENEW_INTERVAL_MS = numEnv("REVIEW_LEASE_RENEW_INTERVAL_MS", 45_000);
const PUBLISH_INTENT_TTL_MS = numEnv("PUBLISH_INTENT_TTL_MS", 120_000);
const RECONCILE_RECHECK_DELAY_MS = numEnv("RECONCILE_RECHECK_DELAY_MS", 20_000);
const RECONCILE_MAX_ROUNDS = numEnv("RECONCILE_MAX_ROUNDS", 3);
const JSON_RETRY_MAX = numEnv("REVIEW_JSON_RETRY_MAX", 3);

/**
 * Soft time budget for one review run. Default 240s = Hobby-safe: it fires
 * the InterruptedError BEFORE the hard 300s Function limit, leaving ~60s for
 * diff/publish/finalize tails. On Pro/dedicated (maxDuration 800) set
 * REVIEW_TIME_BUDGET_MS=740000 via env for the full window.
 */
export function timeBudgetMs(): number {
  return numEnv("REVIEW_TIME_BUDGET_MS", 240_000);
}

function numEnv(name: string, fallback: number): number {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
}

function isTimeoutError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  return error.name === "TimeoutError" || /aborted due to timeout|timed out/i.test(error.message);
}

export interface ReviewJobSpec {
  provider: ReviewJobProvider;
  repositoryId: string;
  prNumber: number;
  /** Head from the webhook payload — provisional identity + freshness base. */
  headSha: string;
  eventType: string;
  traceId?: string | null;
  jobPayload?: Record<string, unknown> | null;
}

/** Per-provider capabilities the runner drives; implemented in the job modules. */
export interface ProviderReviewAdapter {
  /** Current provider refs, or null when the provider API is unavailable. */
  fetchCurrentRefs(): Promise<{ headSha: string; baseSha?: string; startSha?: string; iterationId?: number } | null>;
  /** Build the diff (and load project rules) for the given refs. */
  buildDiff(refs: { headSha: string; baseSha?: string }): Promise<{ diff: string; projectRules?: ProjectRuleFile[] }>;
  /** PR metadata for the review prompt. */
  fetchPrMetadata(): Promise<{ title: string; user: string; body: string | null }>;
  /** Idempotent publish — replace-mode summaries + marker-guarded inlines. */
  publishToProvider(args: { result: ReviewResult; marker: string; fakePr: { title: string; user?: { login?: string }; body?: string | null } }): Promise<Record<string, unknown>>;
  /** Full-pagination marker search — the reconciliation source of truth. */
  findPublishedMarker(marker: string): Promise<{ found: boolean; ref?: Record<string, unknown> }>;
  /** Verdict/severity accounting is provider-agnostic; rendering hook. */
  renderComment(f: any): string;
}

export interface ReviewJobContext {
  spec: ReviewJobSpec;
  adapter: ProviderReviewAdapter;
  /** runId from the durable registration performed by the webhook route. */
  runId?: string;
  /** Lease already issued by claim-next (cron path) — the runner's claim is
   *  then an idempotent re-claim that attaches the canonical identity. */
  initialLease?: { runId: string; leaseToken: string; leaseEpoch: number };
}

function canonicalExternalEventId(spec: ReviewJobSpec, revisionFingerprint: string, configHash: string): string {
  // Must match the control plane's quality-ingest reviewEventId layout.
  return `review:${createHash("sha256")
    .update([spec.provider, spec.repositoryId, spec.prNumber, revisionFingerprint, configHash].join("\0"))
    .digest("hex")}`;
}

export interface ReviewJobOutcome {
  status: "success" | "failed" | "interrupted" | "superseded" | "skipped";
  reason?: string;
}

export async function runReviewJob(ctx: ReviewJobContext): Promise<ReviewJobOutcome> {
  const { spec, adapter } = ctx;
  const startedAt = Date.now();

  // ── V5.2 §6: claim FIRST — the worker owns a valid lease before ANY early
  //    stage (job_claimed, diff building, rules, identity) is recorded. ──
  let lease: { runId: string; leaseToken: string; leaseEpoch: number } | null = null;
  let claimedRunId: string | null = null;
  let claimRecovered = false;
  const effectiveRunId = ctx.initialLease?.runId ?? ctx.runId ?? null;
  if (effectiveRunId) {
    const claimStartedAt = Date.now();
    let claim;
    try {
      claim = await claimReviewJob({
        runId: effectiveRunId,
        leaseToken: ctx.initialLease?.leaseToken ?? null,
        providerVerified: false,
        traceId: spec.traceId ?? null,
      });
    } catch (error) {
      const errorName = error instanceof Error ? error.name : "UnknownError";
      const timeoutCause = isTimeoutError(error) ? "control_plane_claim_timeout" : "none";
      console.error(`[review-job] runId=${effectiveRunId} reviewProvider=${spec.provider} phase=claim batch=none aiProvider=not_started model=not_started requestDurationMs=${Date.now() - claimStartedAt} timeoutCause=${timeoutCause} aiOutcome=unknown errorName=${errorName}`);
      throw error;
    }
    if (!claim.claimed || !claim.leaseToken || !claim.runId) {
      if (claim.reason === "already_running") return { status: "skipped", reason: "already_running" };
      if (claim.reason === "capacity") return { status: "interrupted", reason: "capacity" };
      if (claim.reason === "failed_requires_user_resume") return { status: "skipped", reason: "failed_requires_user_resume" };
      return { status: "skipped", reason: claim.reason ?? "claim_refused" };
    }
    lease = { runId: claim.runId, leaseToken: claim.leaseToken, leaseEpoch: claim.leaseEpoch ?? 0 };
    claimedRunId = claim.runId;
    claimRecovered = claim.recovered === true;
  } else if (ctx.initialLease) {
    lease = { ...ctx.initialLease };
    claimedRunId = ctx.initialLease.runId;
  }

  // Lease loss → abort in-flight AI calls + publish calls immediately.
  const leaseAbort = new AbortController();
  let leaseOwned = lease !== null;
  const renewTimer = lease
    ? setInterval(() => {
        void (async () => {
          if (!lease) return;
          const result = await renewLease(lease).catch(() => ({ owned: false, reason: "network" }));
          if (!result.owned) {
            leaseOwned = false;
            leaseAbort.abort(new LeaseLostError(result.reason ?? "renewal_rejected"));
          }
        })();
      }, RENEW_INTERVAL_MS)
    : null;

  const sink = createReviewTelemetrySink(() => (leaseOwned && lease ? { ...lease } : null));
  /** CRITICAL channel (V5.2 §2A): awaited, bounded-retry, throws on loss. */
  const emitCritical = async (event: ReviewEvent, key: string): Promise<void> => {
    if (!lease) return; // non-job runs have no durable record
    try {
      await appendCriticalReviewEvent(lease, event as Record<string, unknown>, `${lease.runId}:${key}`);
    } catch (error) {
      // V5.2 §2A: critical persistence loss STOPS stage progression — the run
      // becomes interrupted (retryable) instead of faking completion.
      throw new InterruptedError(
        error instanceof Error ? `critical event persistence lost: ${error.message}` : "critical event persistence lost",
        event.phase ?? "telemetry"
      );
    }
  };
  let batchesCompleted = 0;
  let batchesTotal = 0;
  const jsonAttempts = new Map<string, number>();
  const attemptOutcome = new Map<string, string>();

  try {
    // ── Durable claim + recovery record ──
    await emitCritical(
      { event: "job_claimed", stage: "lifecycle", state: "started", provider: spec.provider, detail: ctx.initialLease ? "cron dispatch" : "webhook dispatch" },
      `claim:${lease?.leaseEpoch ?? 0}`
    );
    if (claimRecovered) {
      await emitCritical(
        { event: "recovery_detected", stage: "lifecycle", state: "started", detail: "previous worker died — lease expired; resuming from checkpoints" },
        `recovery:${lease?.leaseEpoch ?? 0}`
      );
    }

    // ── Freshness gate (after claim; stale runs are superseded by SELF) ──
    const refs = await adapter.fetchCurrentRefs();
    if (!refs) {
      await emitCritical({ event: "freshness_blocked", stage: "freshness", state: "interrupted", detail: "provider unavailable" }, `freshness:unavailable:${lease?.leaseEpoch ?? 0}`).catch(() => null);
      await finalize(lease, "interrupted", { failedPhase: "freshness", errorMsg: "provider unavailable — checkpoints preserved" });
      return { status: "interrupted", reason: "provider_unavailable" };
    }
    if (spec.headSha && refs.headSha && refs.headSha !== spec.headSha) {
      await emitCritical(
        { event: "freshness_blocked", stage: "freshness", state: "failed", detail: `stale revision: PR head is now ${refs.headSha.slice(0, 12)}` },
        `freshness:stale:${lease?.leaseEpoch ?? 0}`
      ).catch(() => null);
      if (lease) {
        await supersedeRun(lease, `stale revision: PR head is now ${refs.headSha.slice(0, 12)}`);
        lease = null;
      }
      await registerReviewJob({
        provider: spec.provider,
        repositoryId: spec.repositoryId,
        prNumber: spec.prNumber,
        provisionalRevision: refs.headSha,
        eventType: spec.eventType,
        traceId: spec.traceId ?? null,
        jobPayload: { ...(spec.jobPayload ?? {}), provisionalRevision: refs.headSha },
      }).catch(() => null);
      return { status: "superseded", reason: "stale_revision" };
    }
    await emitCritical({ event: "freshness_completed", stage: "freshness", state: "completed", detail: `head ${refs.headSha.slice(0, 12)}` }, `freshness:ok:${lease?.leaseEpoch ?? 0}`);

    // ── Diff building (durable stage) ──
    await emitCritical({ event: "diff_started", stage: "diff", state: "started" }, `diff:started:${lease?.leaseEpoch ?? 0}`);
    const built = await adapter.buildDiff({ headSha: refs.headSha, baseSha: refs.baseSha });
    const diff = built.diff;
    if (!diff.trim()) {
      await emitCritical({ event: "diff_completed", stage: "diff", state: "skipped", detail: "no readable diff" }, `diff:empty:${lease?.leaseEpoch ?? 0}`).catch(() => null);
      if (lease) {
        await supersedeRun(lease, "no readable diff");
        lease = null;
      }
      return { status: "skipped", reason: "empty_diff" };
    }
    await emitCritical({ event: "diff_completed", stage: "diff", state: "completed", detail: `${diff.length} chars` }, `diff:done:${lease?.leaseEpoch ?? 0}`);

    // ── Rules + canonical identity (durable stages) ──
    const revisionFingerprint = computeRevisionFingerprint({
      provider: spec.provider,
      repositoryId: spec.repositoryId,
      prNumber: spec.prNumber,
      diff,
    });
    const { computeReviewConfigHash } = await import("../reviewer-core/ai-review.ts");
    const configHash = await computeReviewConfigHash({ diff, projectRules: built.projectRules ?? [] });
    await emitCritical(
      { event: "identity_computed", stage: "identity", state: "completed", detail: `fp=${revisionFingerprint.slice(0, 10)} cfg=${configHash.slice(0, 10)}` },
      `identity:${lease?.leaseEpoch ?? 0}`
    );
    const canonical: CanonicalIdentityPayload = {
      revisionFingerprint,
      configHash,
      externalEventId: canonicalExternalEventId(spec, revisionFingerprint, configHash),
      reviewedHeadSha: refs.headSha,
      reviewedBaseSha: refs.baseSha ?? null,
      reviewedStartSha: refs.startSha ?? null,
      reviewedIterationId: refs.iterationId ?? null,
    };

    // ── Bind canonical identity atomically under the SAME lease (V5.2 §6) ──
    if (claimedRunId && lease) {
      const bound = await bindReviewJob({
        runId: claimedRunId,
        leaseToken: lease.leaseToken,
        leaseEpoch: lease.leaseEpoch,
        traceId: spec.traceId ?? null,
        canonical,
      });
      if (!bound.bound) {
        if (bound.reason === "already_running" || bound.reason === "already_completed" || bound.reason === "permanent_failure") {
          return { status: "skipped", reason: bound.reason };
        }
        return { status: "skipped", reason: bound.reason ?? "bind_refused" };
      }
      if (bound.switched && bound.runId && bound.leaseToken) {
        // Execution switched to the canonical row — adopt its lease.
        lease = { runId: bound.runId, leaseToken: bound.leaseToken, leaseEpoch: bound.leaseEpoch ?? lease.leaseEpoch };
      }
      leaseOwned = true;
    }

      // ── Review with checkpoint hooks ──
    const fakePr = await adapter.fetchPrMetadata();
    const hooks: ReviewRunHooks = {
      identity: { revisionFingerprint },
      externalAbort: leaseAbort.signal,
      timeBudgetMs: timeBudgetMs(),
      onEvent: (event: ReviewEvent) => {
        sink.event(event);
        if (["batch_completed", "batch_failed", "plan_saved", "plan_restored", "run_started", "integration_completed", "batch_restored"].includes(event.event)) {
          void sink.flush();
        }
      },
      // CRITICAL channel (V5.2 §2A): awaited + bounded retry + throws on loss.
      criticalEvent: async (event, key) => {
        if (!lease) return;
        await appendCriticalReviewEvent(lease, event as Record<string, unknown>, `${lease.runId}:${key}`);
      },
      attemptOutcome: (batchIndex, phase) => (attemptOutcome.get(`${phase}:${batchIndex}`) as any) ?? "none",
      recordAiAttemptOutcome: async (batchIndex, phase, outcome, errorClass) => {
        if (!lease) return;
        let saved: { ok: boolean; stale?: boolean };
        try {
          saved = await saveReviewCheckpoints({
            runId: lease.runId,
            leaseToken: lease.leaseToken,
            leaseEpoch: lease.leaseEpoch,
            revisionFingerprint,
            configHash,
            checkpoints: [],
            attemptLedger: [{ batchIndex, phase, outcome, errorClass }],
          });
        } catch {
          throw new InterruptedError("AI attempt outcome persistence failed", phase, batchIndex);
        }
        if (saved.stale) {
          leaseOwned = false;
          leaseAbort.abort(new LeaseLostError("ai_attempt_outcome_rejected"));
          throw new InterruptedError("AI attempt outcome persistence rejected", phase, batchIndex);
        }
        if (!saved.ok) {
          throw new InterruptedError("AI attempt outcome persistence failed", phase, batchIndex);
        }
        attemptOutcome.set(`${phase}:${batchIndex}`, outcome);
      },
      onJsonRejected: async (batchIndex, phase, errorClass) => {
        jsonAttempts.set(`${phase}:${batchIndex}`, (jsonAttempts.get(`${phase}:${batchIndex}`) ?? 0) + 1);
        attemptOutcome.set(`${phase}:${batchIndex}`, "rejected");
        if (lease) {
          let saved: { ok: boolean; stale?: boolean };
          try {
            saved = await saveReviewCheckpoints({
              runId: lease.runId,
              leaseToken: lease.leaseToken,
              leaseEpoch: lease.leaseEpoch,
              revisionFingerprint,
              configHash,
              checkpoints: [],
              attemptLedger: [{ batchIndex, phase, outcome: "rejected", errorClass }],
              jsonRejections: [{ batchIndex, phase, errorClass }],
            });
          } catch {
            throw new InterruptedError("JSON rejection persistence failed", phase, batchIndex);
          }
          if (saved.stale) {
            leaseOwned = false;
            leaseAbort.abort(new LeaseLostError("rejection_ledger_rejected"));
            throw new InterruptedError("JSON rejection persistence rejected", phase, batchIndex);
          }
          if (!saved.ok) {
            throw new InterruptedError("JSON rejection persistence failed", phase, batchIndex);
          }
        }
      },
      jsonAttempts: (batchIndex, phase) => jsonAttempts.get(`${phase}:${batchIndex}`) ?? 0,
      loadResumeState: async (identity) => {
        const loaded = await loadReviewCheckpoints({
          repositoryId: spec.repositoryId,
          prNumber: spec.prNumber,
          revisionFingerprint: identity.revisionFingerprint,
          configHash: identity.configHash,
        }).catch(() => null);
        if (!loaded) return null;
        // Seed the JSON contract attempt ledger (cross-run budget) and the
        // AI-attempt outcome map (uncertainty gate, V5.2 §3).
        for (const row of loaded.jsonAttempts ?? []) {
          jsonAttempts.set(`${row.phase}:${row.batchIndex}`, row.attempts);
        }
        for (const row of loaded.aiAttempts ?? []) {
          attemptOutcome.set(`${row.phase}:${row.batchIndex}`, row.lastOutcome ?? "none");
        }
        return {
          plan: loaded.plan
            ? {
                groups: loaded.plan.groups as any[],
                batchFileIds: loaded.plan.batchFileIds as number[][],
                batchCount: Array.isArray(loaded.plan.batchFileIds) ? (loaded.plan.batchFileIds as unknown[][]).length : 0,
                source: (loaded.plan.source as "ai" | "deterministic") ?? "deterministic",
              }
            : null,
          batches: loaded.batches.map((batch) => ({
            checkpointType: batch.checkpointType,
            batchIndex: batch.batchIndex,
            batchCount: batch.batchCount,
            payload: batch.payload as any,
            provider: batch.provider ?? null,
            model: batch.model ?? null,
          })),
        };
      },
      savePlan: async (plan, identity) => {
        // V5.2 §5: plan checkpoint + plan_saved event atomically; persistence
        // failure STOPS the run (engine escalates to InterruptedError).
        const saved = await saveReviewCheckpoints({
          runId: lease!.runId,
          leaseToken: lease!.leaseToken,
          leaseEpoch: lease!.leaseEpoch,
          revisionFingerprint: identity.revisionFingerprint,
          configHash: identity.configHash,
          checkpoints: [],
          plan: { groups: plan.groups, batchFileIds: plan.batchFileIds, source: plan.source, provider: spec.provider },
        });
        if (saved.stale) {
          leaseOwned = false;
          leaseAbort.abort(new LeaseLostError("plan_save_rejected"));
        }
        if (!saved.ok && !saved.stale) {
          throw new InterruptedError("plan persistence failed", "planning");
        }
      },
      saveBatch: async (batch, identity) => {
        // V5.2 §5: checkpoint + batch_completed event in ONE transaction;
        // persistence failure STOPS the run — the batch is re-executed on
        // resume (never marked completed without a durable checkpoint).
        const persist = () => saveReviewCheckpoints({
          runId: lease!.runId,
          leaseToken: lease!.leaseToken,
          leaseEpoch: lease!.leaseEpoch,
          revisionFingerprint: identity.revisionFingerprint,
          configHash: identity.configHash,
          checkpoints: [{
            checkpointType: batch.checkpointType,
            batchIndex: batch.batchIndex,
            batchCount: batch.batchCount,
            payload: batch.payload,
            provider: batch.provider ?? spec.provider,
            model: batch.model ?? null,
          }],
          events: [{
            event: batch.checkpointType === "integration" ? "integration_completed" : "batch_completed",
            stage: batch.checkpointType === "integration" ? "integration" : "batch",
            state: "completed",
            phase: batch.checkpointType === "integration" ? "integration" : "review",
            batchIndex: batch.checkpointType === "integration" ? 0 : batch.batchIndex,
            batchCount: batch.batchCount,
            provider: batch.provider ?? spec.provider,
            findings: Array.isArray(batch.payload.findings) ? batch.payload.findings.length : null,
            idempotencyKey: `${batch.checkpointType}:${batch.batchIndex}:completed`,
          }, {
            event: "ai_attempt_completed",
            stage: "ai_attempt",
            state: "completed",
            phase: batch.checkpointType === "integration" ? "integration" : "review",
            batchIndex: batch.checkpointType === "integration" ? 0 : batch.batchIndex,
            batchCount: batch.batchCount,
            provider: batch.provider ?? spec.provider,
            model: batch.model ?? null,
            attempt: 1,
            idempotencyKey: `ai:${batch.checkpointType === "integration" ? "integration" : "review"}:${batch.checkpointType === "integration" ? 0 : batch.batchIndex}:1:outcome`,
          }],
          attemptLedger: [{
            batchIndex: batch.checkpointType === "integration" ? 0 : batch.batchIndex,
            phase: batch.checkpointType === "integration" ? "integration" : "review",
            outcome: "completed",
          }],
        });
        let saved = await persist();
        if (!saved.ok && !saved.stale) saved = await persist(); // one bounded retry
        if (saved.stale) {
          leaseOwned = false;
          leaseAbort.abort(new LeaseLostError("checkpoint_write_rejected"));
        }
        if (!saved.ok) {
          throw new InterruptedError(
            batch.checkpointType === "integration" ? "integration persistence failed" : `batch ${batch.batchIndex} persistence failed`,
            batch.checkpointType === "integration" ? "integration" : "review",
            batch.checkpointType === "integration" ? undefined : batch.batchIndex
          );
        }
        if (batch.checkpointType === "batch") {
          batchesCompleted = Math.max(batchesCompleted, batch.batchIndex);
          batchesTotal = batch.batchCount;
          sink.setProgress(batchesCompleted, batchesTotal);
        }
      },
    };

    let result: ReviewResult;
    try {
      result = await executeReview({
        diff,
        fakePr: { title: fakePr.title, user: { login: fakePr.user }, body: fakePr.body },
        renderComment: adapter.renderComment,
        projectRules: built.projectRules ?? [],
        trace: spec.traceId ? { traceId: spec.traceId, reviewFingerprint: revisionFingerprint } : undefined,
        hooks,
      });
    } catch (error) {
      if (error instanceof LeaseLostError) throw error;
      if (error instanceof InterruptedError) {
        await finalize(lease, "interrupted", {
          failedPhase: error.phase.slice(0, 50),
          errorMsg: error.message.slice(0, 2000),
          batchesCompleted, batchesTotal,
        });
        return { status: "interrupted", reason: error.phase };
      }
      // JSON contract exhaustion escalates to permanent (approved decision):
      // the ledger counts ALL generations for the failing (batch, phase),
      // seeded from the control plane and incremented live on each rejection.
      const message = String((error as Error).message || error);
      const jsonContractFailure = message.includes("did not contain the required review JSON");
      const exhausted = [...jsonAttempts.values()].some((attempts) => attempts >= JSON_RETRY_MAX);
      await finalize(lease, "failed", {
        failureClass: jsonContractFailure && exhausted ? "permanent" : "transient",
        failedPhase: "review",
        errorMsg: message.slice(0, 2000),
        batchesCompleted, batchesTotal,
      });
      return { status: "failed", reason: message.slice(0, 200) };
    }

    // ── Mandatory renewal gate before publishing ──
    if (lease) {
      const renewal = await renewLease(lease).catch(() => ({ owned: false, reason: "network" }));
      if (!renewal.owned) {
        throw new LeaseLostError(renewal.reason ?? "pre_publish_renewal_rejected");
      }
    }

    // ── Freshness gate before publishing ──
    const currentRefs = await adapter.fetchCurrentRefs();
    if (!currentRefs) {
      await finalize(lease, "interrupted", { failedPhase: "freshness", errorMsg: "provider unavailable before publish — checkpoints preserved" });
      return { status: "interrupted", reason: "freshness_provider_unavailable" };
    }
    const fresh =
      currentRefs.headSha === refs.headSha &&
      (!refs.baseSha || !currentRefs.baseSha || currentRefs.baseSha === refs.baseSha) &&
      (!refs.startSha || !currentRefs.startSha || currentRefs.startSha === refs.startSha) &&
      (refs.iterationId === undefined || currentRefs.iterationId === undefined || currentRefs.iterationId === refs.iterationId);
    if (!fresh) {
      if (lease) {
        await supersedeRun(lease, `revision moved before publish (head now ${currentRefs.headSha.slice(0, 12)})`);
        lease = null; // lease epoch bumped — do not finalize with a dead token
      }
      // Make sure the newest content is durably queued.
      await registerReviewJob({
        provider: spec.provider,
        repositoryId: spec.repositoryId,
        prNumber: spec.prNumber,
        provisionalRevision: currentRefs.headSha,
        eventType: spec.eventType,
        jobPayload: { ...(spec.jobPayload ?? {}), provisionalRevision: currentRefs.headSha },
      }).catch(() => null);
      return { status: "superseded", reason: "revision_moved_before_publish" };
    }

    // ── Publish: intent (T1) → idempotent provider publish → confirm (T2) ──
    const marker = buildReviewMarker({
      provider: spec.provider,
      repositoryId: spec.repositoryId,
      prNumber: spec.prNumber,
      revisionFingerprint,
      configHash,
    });

    if (lease) {
      const intent = await acquirePublishIntent(lease);
      if (!intent.granted) {
        if (intent.reason === "already_published") {
          // Published by a previous life of this run — reconcile and finalize.
          const found = await adapter.findPublishedMarker(marker);
          if (found.found) {
            await confirmPublish({ runId: lease.runId }, { leaseToken: lease.leaseToken, leaseEpoch: lease.leaseEpoch }, found.ref ?? null);
          }
          return await finishSuccess(lease, result, marker, startedAt, undefined, { revisionFingerprint, configHash, diff });
        }
        // intent_pending / lock-held / attempts_exhausted → interrupted; cron
        // re-claims and reconciles the holder per protocol.
        await finalize(lease, "interrupted", { failedPhase: "publish", errorMsg: `publish intent refused: ${intent.reason}` });
        return { status: "interrupted", reason: `publish_intent_${intent.reason}` };
      }
    }

    let publishRef: Record<string, unknown> | undefined;
    try {
      publishRef = await adapter.publishToProvider({ result, marker, fakePr: { title: fakePr.title, user: { login: fakePr.user }, body: fakePr.body } });
    } catch (publishError) {
      const message = String((publishError as Error).message || publishError);
      // Uncertain outcome (timeout/lost response) → reconcile, never blind reset.
      const resolved = await reconcileOwnPublish(lease, marker, adapter);
      if (resolved === "found") {
        return await finishSuccess(lease, result, marker, startedAt, undefined, { revisionFingerprint, configHash, diff });
      }
      if (resolved === "absent" && lease) {
        // Publish FAILED with proven absence — a retry-able transient failure.
        await resetPublish({ runId: lease.runId }, { leaseToken: lease.leaseToken, leaseEpoch: lease.leaseEpoch }, `confirmed absent: ${message.slice(0, 300)}`);
        await finalize(lease, "failed", { failureClass: "transient", failedPhase: "publish", errorMsg: message.slice(0, 2000) });
        return { status: "failed", reason: "publish_failed_absent" };
      }
      if (lease) {
        await finalize(lease, "interrupted", { failedPhase: "publish", errorMsg: `publish uncertain: ${message.slice(0, 1800)}` });
      }
      return { status: "interrupted", reason: "publish_uncertain" };
    }

    if (lease) {
      const confirmed = await confirmPublish(
        { runId: lease.runId },
        { leaseToken: lease.leaseToken, leaseEpoch: lease.leaseEpoch },
        publishRef ?? null
      );
      if (!confirmed) {
        // Lease lost between publish and confirm — cron reconciles by marker.
        throw new LeaseLostError("publish_confirm_rejected");
      }
    }

    return await finishSuccess(lease, result, marker, startedAt, publishRef, { revisionFingerprint, configHash, diff });
  } catch (error) {
    if (error instanceof LeaseLostError) {
      // Stale worker — never finalize with a dead lease; cron re-claims.
      console.warn(`[review-job] ${spec.provider} PR #${spec.prNumber}: ${error.message}`);
      return { status: "interrupted", reason: "lease_lost" };
    }
    if (error instanceof InterruptedError) {
      await finalize(lease, "interrupted", { failedPhase: error.phase.slice(0, 50), errorMsg: error.message.slice(0, 2000) });
      return { status: "interrupted", reason: error.phase };
    }
    const message = String((error as Error).message || error);
    console.error(`[review-job] ${spec.provider} PR #${spec.prNumber} failed:`, message);
    await finalize(lease, "failed", {
      failureClass: message.includes("review limit") ? "permanent" : "transient",
      errorMsg: message.slice(0, 2000),
      failedPhase: "review",
    });
    return { status: "failed", reason: message.slice(0, 200) };
  } finally {
    if (renewTimer) clearInterval(renewTimer);
    void sink.flush();
  }

  // ── helpers ──

  async function finalize(
    leaseRef: { runId: string; leaseToken: string; leaseEpoch: number } | null,
    status: "success" | "failed" | "interrupted" | "superseded",
    extra: {
      failureClass?: "transient" | "permanent";
      verdict?: string;
      findings?: number;
      errorMsg?: string;
      failedPhase?: string;
      batchesCompleted?: number;
      batchesTotal?: number;
      publishedAt?: string;
    } = {}
  ): Promise<void> {
    if (!leaseRef) return;
    await finalizeReviewRun({
      runId: leaseRef.runId,
      leaseToken: leaseRef.leaseToken,
      leaseEpoch: leaseRef.leaseEpoch,
      status,
      failureClass: extra.failureClass ?? null,
      verdict: extra.verdict ?? null,
      findings: extra.findings ?? null,
      durationMs: Date.now() - startedAt,
      errorMsg: extra.errorMsg ?? null,
      failedPhase: extra.failedPhase ?? null,
      batchesTotal: extra.batchesTotal ?? batchesTotal ?? null,
      batchesCompleted: extra.batchesCompleted ?? batchesCompleted ?? null,
    }).catch((error) => {
      console.error(`[review-job] finalize failed:`, error instanceof Error ? error.message : error);
    });
  }

  /** Reconciliation for THIS run's uncertain publish — §V5.1 protocol. */
  async function reconcileOwnPublish(
    leaseRef: { runId: string; leaseToken: string; leaseEpoch: number } | null,
    marker: string,
    providerAdapter: ProviderReviewAdapter
  ): Promise<"found" | "absent" | "uncertain"> {
    if (!leaseRef) return "uncertain";
    for (let round = 1; round <= RECONCILE_MAX_ROUNDS; round++) {
      // Pass 1: immediate. Pass 2/3: spaced re-checks cover any in-flight
      // provider-side creation. Absence in ALL passes of ALL rounds = proven.
      for (let pass = 1; pass <= 3; pass++) {
        let found: { found: boolean; ref?: Record<string, unknown> };
        try {
          found = await providerAdapter.findPublishedMarker(marker);
        } catch {
          found = { found: false }; // provider blip — a later pass re-checks
        }
        sink.event({ event: "reconcile_pass", phase: "publish", detail: `round=${round} pass=${pass} found=${found.found}` });
        void sink.flush();
        if (found.found) {
          await confirmPublish(
            { runId: leaseRef.runId },
            { leaseToken: leaseRef.leaseToken, leaseEpoch: leaseRef.leaseEpoch },
            found.ref ?? null
          );
          return "found";
        }
        // Spaced re-checks: pass 2 after the initial delay, pass 3 after a
        // short follow-up — covers provider-side in-flight creation.
        await new Promise((resolve) => setTimeout(resolve, pass === 1 ? RECONCILE_RECHECK_DELAY_MS : 5_000));
      }
    }
    return "absent";
  }

  /** Structured report → finalize(success) — the single success exit. */
  async function finishSuccess(
    leaseRef: { runId: string; leaseToken: string; leaseEpoch: number } | null,
    result: ReviewResult,
    marker: string,
    jobStartedAt: number,
    publishRef?: Record<string, unknown>,
    identityForReport?: { revisionFingerprint: string; configHash: string; diff: string }
  ): Promise<ReviewJobOutcome> {
    const authorFromPayload = (spec.jobPayload?.authorDisplayName as string) || "unknown";
    try {
      const { reportStructuredReview } = await import("../control-plane.ts");
      await reportStructuredReview({
        provider: spec.provider,
        repositoryId: spec.repositoryId,
        prNumber: spec.prNumber,
        revision: identityForReport?.revisionFingerprint ?? "unknown",
        configHash: identityForReport?.configHash ?? "unknown",
        eventType: spec.eventType,
        verdict: result.verdict,
        durationMs: jobStartedAt ? Date.now() - jobStartedAt : 0,
        author: {
          id: (spec.jobPayload?.authorId as string) || authorFromPayload,
          displayName: authorFromPayload,
          isBot: /\[bot\]$|bot$/i.test(authorFromPayload),
        },
        ...(identityForReport ? diffStats(identityForReport.diff) : { changedFiles: 0, changedLines: 0 }),
        prState: (spec.jobPayload?.prState as string) || "open",
        mergedAt: null,
        findings: telemetryFindings(result.allFindings),
      });
      void marker;
    } catch (reportError) {
      console.warn(`[review-job] structured report failed:`, reportError instanceof Error ? reportError.message : reportError);
    }
    await finalize(leaseRef, "success", {
      verdict: result.verdict,
      findings: result.allFindings.length,
      publishedAt: new Date().toISOString(),
    });
    return { status: "success" };
  }
}
