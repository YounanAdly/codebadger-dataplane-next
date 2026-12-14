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
import { AiOperationDeferred, AiOperationFailed, AiPersistenceError } from "../reviewer-core/ai-errors.ts";
import { createControlPlaneAiStore } from "../reviewer-core/ai-store.ts";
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
import { runTitleAfterSuccess, type TitleProviderOps } from "./title-operation.ts";

const RENEW_INTERVAL_MS = numEnv("REVIEW_LEASE_RENEW_INTERVAL_MS", 45_000);
const PUBLISH_INTENT_TTL_MS = numEnv("PUBLISH_INTENT_TTL_MS", 120_000);
const RECONCILE_RECHECK_DELAY_MS = numEnv("RECONCILE_RECHECK_DELAY_MS", 20_000);
const RECONCILE_MAX_ROUNDS = numEnv("RECONCILE_MAX_ROUNDS", 3);

/**
 * Soft time budget for one INVOCATION (measured from when the Function
 * started, not from when the review began). Default 240s = Hobby-safe: AI
 * attempts are not started without a minimum window left and are cut at this
 * deadline, leaving ~60s for diff/publish/finalize tails before the hard
 * 300s Function limit. On Pro/dedicated (maxDuration 800) set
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
  buildDiff(refs: { headSha: string; baseSha?: string }): Promise<{ diff: string; partial?: boolean; projectRules?: ProjectRuleFile[] }>;
  /** PR metadata for the review prompt. */
  fetchPrMetadata(): Promise<{ title: string; user: string; body: string | null }>;
  /** Idempotent publish — replace-mode summaries + marker-guarded inlines. */
  publishToProvider(args: { result: ReviewResult; marker: string; fakePr: { title: string; user?: { login?: string }; body?: string | null } }): Promise<Record<string, unknown>>;
  /** Full-pagination marker search — the reconciliation source of truth. */
  findPublishedMarker(marker: string): Promise<{ found: boolean; ref?: Record<string, unknown> }>;
  /** Verdict/severity accounting is provider-agnostic; rendering hook. */
  renderComment(f: any): string;
  /** Optional once-per-PR title operation support (Azure DevOps). */
  title?: TitleProviderOps;
}

export interface ReviewJobContext {
  spec: ReviewJobSpec;
  adapter: ProviderReviewAdapter;
  /** runId from the durable registration performed by the webhook route. */
  runId?: string;
  /** Lease already issued by claim-next (cron path) — the runner's claim is
   *  then an idempotent re-claim that attaches the canonical identity. */
  initialLease?: { runId: string; leaseToken: string; leaseEpoch: number };
  /** Epoch ms when the hosting invocation started (the webhook/cron request),
   *  so the soft deadline accounts for time spent before the runner began. */
  invocationStartedAt?: number;
}

function canonicalExternalEventId(spec: ReviewJobSpec, revisionFingerprint: string, configHash: string): string {
  // Must match the control plane's quality-ingest reviewEventId layout.
  return `review:${createHash("sha256")
    .update([spec.provider, spec.repositoryId, spec.prNumber, revisionFingerprint, configHash].join("\0"))
    .digest("hex")}`;
}

export interface ReviewJobOutcome {
  status: "success" | "failed" | "interrupted" | "superseded" | "skipped" | "retry_wait";
  reason?: string;
}

export async function runReviewJob(ctx: ReviewJobContext): Promise<ReviewJobOutcome> {
  const { spec, adapter } = ctx;
  const startedAt = Date.now();
  const deadlineAt = (ctx.invocationStartedAt ?? startedAt) + timeBudgetMs();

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
      identity: { revisionFingerprint, repositoryId: spec.repositoryId, prNumber: spec.prNumber },
      externalAbort: leaseAbort.signal,
      // Durable AI execution: every provider request is counted, saved and
      // retried (durably) by the Control Plane; attempts are deadline-aware.
      ai: lease
        ? {
            store: createControlPlaneAiStore(() => (lease ? { kind: "run", runId: lease.runId, leaseToken: lease.leaseToken, leaseEpoch: lease.leaseEpoch } : null)),
            deadlineAt,
          }
        : undefined,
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
      loadResumeState: async (identity) => {
        const loaded = await loadReviewCheckpoints({
          repositoryId: spec.repositoryId,
          prNumber: spec.prNumber,
          revisionFingerprint: identity.revisionFingerprint,
          configHash: identity.configHash,
        }).catch(() => null);
        if (!loaded) {
          // Never continue blind: without the checkpoints every completed
          // batch would be paid for again. Interrupt; cron resumes later.
          if (lease) throw new InterruptedError("checkpoint load failed — not resuming without saved progress", "resume");
          return null;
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
          ...(plan.attemptId ? { attemptCheckpointed: [plan.attemptId] } : {}),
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
          }],
          // The AI attempt that produced this result is marked `checkpointed`
          // in the SAME transaction (its saved response is then consumed).
          ...(batch.attemptId ? { attemptCheckpointed: [batch.attemptId] } : {}),
        });
        const settle = (): Promise<{ ok: boolean; stale?: boolean }> => persist().catch(() => ({ ok: false }));
        let saved = await settle();
        if (!saved.ok && !saved.stale) saved = await settle(); // one bounded retry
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
        reportScope: { revision: refs.headSha, partial: built.partial },
        projectRules: built.projectRules ?? [],
        trace: spec.traceId ? { traceId: spec.traceId, reviewFingerprint: revisionFingerprint } : undefined,
        hooks,
      });
    } catch (error) {
      if (error instanceof LeaseLostError) throw error;
      if (error instanceof AiOperationDeferred) {
        // A retryable AI failure: the Control Plane already counted the
        // attempt and scheduled the next one. Park the run durably — cron
        // resumes it when `retryNotBefore` has passed. Nothing sleeps here.
        await finalize(lease, "retry_wait", {
          retryNotBefore: error.nextRetryAt,
          failedPhase: error.phase.slice(0, 50),
          errorMsg: `AI ${error.phase}${error.batchIndex ? ` batch ${error.batchIndex}` : ""} failed (${error.errorClass ?? "retryable"}); next attempt not before ${error.nextRetryAt}`,
          batchesCompleted, batchesTotal,
        });
        return { status: "retry_wait", reason: error.phase };
      }
      if (error instanceof AiOperationFailed) {
        // Permanent error or the 6-attempt budget is spent: final until the
        // user explicitly resumes (which opens a new retry cycle).
        await finalize(lease, "failed", {
          failureClass: error.permanent ? "permanent" : "transient",
          failedPhase: error.phase.slice(0, 50),
          errorMsg: error.message.slice(0, 2000),
          batchesCompleted, batchesTotal,
        });
        return { status: "failed", reason: `${error.reason}:${error.errorClass}`.slice(0, 200) };
      }
      if (error instanceof AiPersistenceError) {
        await finalize(lease, "interrupted", {
          failedPhase: "ai_persistence",
          errorMsg: error.message.slice(0, 2000),
          batchesCompleted, batchesTotal,
        });
        return { status: "interrupted", reason: "ai_persistence" };
      }
      if (error instanceof InterruptedError) {
        await finalize(lease, "interrupted", {
          failedPhase: error.phase.slice(0, 50),
          errorMsg: error.message.slice(0, 2000),
          batchesCompleted, batchesTotal,
        });
        return { status: "interrupted", reason: error.phase };
      }
      const message = String((error as Error).message || error);
      await finalize(lease, "failed", {
        failureClass: message.includes("review limit") ? "permanent" : "transient",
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
    status: "success" | "failed" | "interrupted" | "superseded" | "retry_wait",
    extra: {
      failureClass?: "transient" | "permanent";
      retryNotBefore?: string;
      verdict?: string;
      findings?: number;
      errorMsg?: string;
      failedPhase?: string;
      batchesCompleted?: number;
      batchesTotal?: number;
      publishedAt?: string;
    } = {}
  ): Promise<boolean> {
    if (!leaseRef) return false;
    try {
      const acknowledged = await finalizeReviewRun({
        runId: leaseRef.runId,
        leaseToken: leaseRef.leaseToken,
        leaseEpoch: leaseRef.leaseEpoch,
        status,
        failureClass: extra.failureClass ?? null,
        retryNotBefore: extra.retryNotBefore ?? null,
        verdict: extra.verdict ?? null,
        findings: extra.findings ?? null,
        durationMs: Date.now() - startedAt,
        errorMsg: extra.errorMsg ?? null,
        failedPhase: extra.failedPhase ?? null,
        batchesTotal: extra.batchesTotal ?? batchesTotal ?? null,
        batchesCompleted: extra.batchesCompleted ?? batchesCompleted ?? null,
        publishedAt: extra.publishedAt ?? null,
      });
      return acknowledged !== null && acknowledged.finalized !== false;
    } catch (error) {
      console.error(`[review-job] finalize failed:`, error instanceof Error ? error.message : error);
      return false;
    }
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

  /**
   * The single success exit. Order matters (V6): publish-confirm (already
   * done by the caller) → finalize(success) → structured report → title.
   * Finalizing BEFORE the report removes the old race where the report route
   * flipped the run to `success` under the worker and made the worker's own
   * finalize conflict; the report is best-effort telemetry afterwards.
   */
  async function finishSuccess(
    leaseRef: { runId: string; leaseToken: string; leaseEpoch: number } | null,
    result: ReviewResult,
    marker: string,
    jobStartedAt: number,
    publishRef?: Record<string, unknown>,
    identityForReport?: { revisionFingerprint: string; configHash: string; diff: string }
  ): Promise<ReviewJobOutcome> {
    const finalized = await finalize(leaseRef, "success", {
      verdict: result.verdict,
      findings: result.allFindings.length,
      publishedAt: new Date().toISOString(),
    });
    if (leaseRef && !finalized) {
      // The review IS published, but the success was not durably recorded.
      // Leave the run resumable: cron re-claims it, publish-intent reports
      // `already_published`, and the idempotent finalize completes it.
      return { status: "interrupted", reason: "finalize_not_acknowledged" };
    }
    // The lease is released — stop renewing it so a late renewal rejection
    // cannot abort the title operation below.
    if (renewTimer) clearInterval(renewTimer);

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

    // Once-per-PR AI title (never part of the review outcome).
    if (leaseRef && adapter.title) {
      await runTitleAfterSuccess({
        provider: spec.provider,
        repositoryId: spec.repositoryId,
        prNumber: spec.prNumber,
        runId: leaseRef.runId,
        ops: adapter.title,
        deadlineAt,
      });
    }
    return { status: "success" };
  }
}
