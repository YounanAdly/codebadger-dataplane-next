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
  claimReviewJob,
  acquirePublishIntent,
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

function numEnv(name: string, fallback: number): number {
  const v = Number(process.env[name]);
  return Number.isFinite(v) && v > 0 ? v : fallback;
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

  // ── Freshness BEFORE claim: never spend tokens on a stale revision ──
  const refs = await adapter.fetchCurrentRefs();
  if (!refs) {
    // Provider API unavailable — leave the job queued; cron retries later.
    console.warn(`[review-job] ${spec.provider} PR #${spec.prNumber}: provider unavailable — leaving job queued`);
    return { status: "interrupted", reason: "provider_unavailable" };
  }
  if (spec.headSha && refs.headSha && refs.headSha !== spec.headSha) {
    // The payload head is no longer current. Mark this run stale and make
    // sure the CURRENT revision is durably queued for review.
    if (ctx.runId) {
      const claim = await claimReviewJob({ runId: ctx.runId, providerVerified: false });
      if (claim.claimed && claim.leaseToken) {
        await supersedeRun(
          { runId: ctx.runId, leaseToken: claim.leaseToken, leaseEpoch: claim.leaseEpoch! },
          `stale revision: PR head is now ${refs.headSha.slice(0, 12)}`
        );
      } else if (claim.reason === "already_running") {
        // A newer revision's review is already active — nothing to do.
        return { status: "superseded", reason: "stale_revision" };
      }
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

  // ── Build diff → canonical identity → claim ──
  const built = await adapter.buildDiff({ headSha: refs.headSha, baseSha: refs.baseSha });
  const diff = built.diff;
  if (!diff.trim()) {
    if (ctx.runId) {
      const claim = await claimReviewJob({ runId: ctx.runId, providerVerified: true });
      if (claim.claimed && claim.leaseToken) {
        await supersedeRun({ runId: ctx.runId, leaseToken: claim.leaseToken, leaseEpoch: claim.leaseEpoch! }, "no readable diff");
      }
    }
    return { status: "skipped", reason: "empty_diff" };
  }

  const revisionFingerprint = computeRevisionFingerprint({
    provider: spec.provider,
    repositoryId: spec.repositoryId,
    prNumber: spec.prNumber,
    diff,
  });
  // Full canonical identity BEFORE claiming — same rule loading + model
  // resolution as the engine, so dedup (success/permanent) runs pre-token.
  const { computeReviewConfigHash } = await import("../reviewer-core/ai-review.ts");
  const configHash = await computeReviewConfigHash({ diff, projectRules: built.projectRules ?? [] });
  const canonical: CanonicalIdentityPayload = {
    revisionFingerprint,
    configHash,
    externalEventId: canonicalExternalEventId(spec, revisionFingerprint, configHash),
    reviewedHeadSha: refs.headSha,
    reviewedBaseSha: refs.baseSha ?? null,
    reviewedStartSha: refs.startSha ?? null,
    reviewedIterationId: refs.iterationId ?? null,
  };

  // ── Claim (canonical attach + sibling supersede) ──
  let lease: { runId: string; leaseToken: string; leaseEpoch: number } | null = null;
  if (ctx.runId) {
    const claim = await claimReviewJob({
      runId: ctx.runId,
      leaseToken: ctx.initialLease?.leaseToken ?? null,
      providerVerified: true,
      traceId: spec.traceId ?? null,
      canonical,
    });
    if (!claim.claimed) {
      if (claim.reason === "pr_busy" || claim.reason === "already_running") {
        return { status: "skipped", reason: claim.reason };
      }
      if (claim.reason === "capacity") {
        return { status: "interrupted", reason: "capacity" };
      }
      return { status: "skipped", reason: claim.reason ?? "claim_refused" };
    }
    lease = { runId: claim.runId!, leaseToken: claim.leaseToken!, leaseEpoch: claim.leaseEpoch! };
  } else if (ctx.initialLease) {
    lease = { ...ctx.initialLease };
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
  let batchesCompleted = 0;
  let batchesTotal = 0;
  const jsonAttempts = new Map<string, number>();

  try {
    // ── Review with checkpoint hooks ──
    const fakePr = await adapter.fetchPrMetadata();
    const hooks: ReviewRunHooks = {
      identity: { revisionFingerprint },
      externalAbort: leaseAbort.signal,
      timeBudgetMs: numEnv("REVIEW_TIME_BUDGET_MS", 740_000),
      onEvent: (event: ReviewEvent) => {
        sink.event(event);
        if (["batch_completed", "batch_failed", "plan_saved", "plan_restored", "run_started", "integration_completed", "batch_restored"].includes(event.event)) {
          void sink.flush();
        }
      },
      onJsonRejected: (batchIndex, phase) => {
        jsonAttempts.set(`${phase}:${batchIndex}`, (jsonAttempts.get(`${phase}:${batchIndex}`) ?? 0) + 1);
        if (lease) {
          void saveReviewCheckpoints({
            runId: lease.runId,
            leaseToken: lease.leaseToken,
            leaseEpoch: lease.leaseEpoch,
            revisionFingerprint,
            configHash,
            checkpoints: [],
            jsonRejections: [{ batchIndex, phase, errorClass: "json_rejected" }],
          }).then((saved) => {
            if (saved.stale) {
              leaseOwned = false;
              leaseAbort.abort(new LeaseLostError("rejection_ledger_rejected"));
            }
          }).catch(() => null);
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
        // Seed the JSON contract attempt ledger (cross-run budget).
        for (const row of loaded.jsonAttempts ?? []) {
          jsonAttempts.set(`${row.phase}:${row.batchIndex}`, row.attempts);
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
        await saveReviewCheckpoints({
          runId: lease!.runId,
          leaseToken: lease!.leaseToken,
          leaseEpoch: lease!.leaseEpoch,
          revisionFingerprint: identity.revisionFingerprint,
          configHash: identity.configHash,
          checkpoints: [],
          plan: { groups: plan.groups, batchFileIds: plan.batchFileIds, source: plan.source, provider: spec.provider },
        });
      },
      saveBatch: async (batch, identity) => {
        const saved = await saveReviewCheckpoints({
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
          }],
        });
        if (saved.stale) {
          leaseOwned = false;
          leaseAbort.abort(new LeaseLostError("checkpoint_write_rejected"));
        }
        if (batch.checkpointType === "batch") {
          batchesCompleted = Math.max(batchesCompleted, batch.batchIndex);
          batchesTotal = batch.batchCount;
          sink.setProgress(batchesCompleted, batchesTotal);
        }
      },
    };

    const canonical = (configHash: string): CanonicalIdentityPayload => ({
      revisionFingerprint,
      configHash,
      externalEventId: canonicalExternalEventId(spec, revisionFingerprint, configHash),
      reviewedHeadSha: refs.headSha,
      reviewedBaseSha: refs.baseSha ?? null,
      reviewedStartSha: refs.startSha ?? null,
      reviewedIterationId: refs.iterationId ?? null,
    });
    void canonical;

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
          return await finishSuccess(lease, result, marker, startedAt);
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
        return await finishSuccess(lease, result, marker, startedAt);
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

    return await finishSuccess(lease, result, marker, startedAt, publishRef);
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
    publishRef?: Record<string, unknown>
  ): Promise<ReviewJobOutcome> {
    const authorFromPayload = (spec.jobPayload?.authorDisplayName as string) || "unknown";
    try {
      const { reportStructuredReview } = await import("../control-plane.ts");
      await reportStructuredReview({
        provider: spec.provider,
        repositoryId: spec.repositoryId,
        prNumber: spec.prNumber,
        revision: revisionFingerprint,
        configHash,
        eventType: spec.eventType,
        verdict: result.verdict,
        durationMs: jobStartedAt ? Date.now() - jobStartedAt : 0,
        author: {
          id: (spec.jobPayload?.authorId as string) || authorFromPayload,
          displayName: authorFromPayload,
          isBot: /\[bot\]$|bot$/i.test(authorFromPayload),
        },
        ...diffStats(diff),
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
