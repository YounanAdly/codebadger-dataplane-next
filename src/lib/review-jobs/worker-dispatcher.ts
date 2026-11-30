// src/lib/review-jobs/worker-dispatcher.ts
/**
 * Worker dispatcher — separates the HTTP acknowledgment from the background
 * execution so external schedulers (cron-job.org, 30s HTTP timeout) only wait
 * for the claim, never for the review.
 *
 * Flow (Vercel Hobby compatibility, temporary):
 *   auth → claimNextReviewJob (atomic, one job per invocation)
 *        → schedule(() => runReviewJob(...)) via Next.js after()
 *        → return 200 { ok, claimed, runId } immediately.
 *
 * `after()` (waitUntil) extends the Vercel Function lifetime after the
 * response is sent — the background review continues independently of the
 * scheduler's HTTP connection, subject only to the Function maxDuration.
 *
 * If scheduling fails AFTER a claim succeeded, the claimed job is NOT
 * force-released (no fencing bypass): it stays `running` with a fresh lease
 * and becomes automatically recoverable once the lease expires (claim-next
 * reclaims stale-running jobs). Logged loudly for the runbook.
 */
import crypto from "node:crypto";
import { claimNextReviewJob, recordTitleOutcome, type ReviewJobClaim } from "../control-plane.ts";
import { runReviewJob, timeBudgetMs, type ProviderReviewAdapter, type ReviewJobSpec } from "./runner.ts";
import { createGithubAdapter } from "./github-job.ts";
import { createGitLabAdapter } from "./gitlab-job.ts";
import { createAzureAdapter } from "./azure-job.ts";
import { processTitleOperation } from "./title-operation.ts";

export interface DispatchResult {
  ok: boolean;
  claimed: boolean;
  runId?: string;
  /** What was claimed: queued | interrupted | retry | recovery | title. */
  claimedKind?: string;
  reason?: string;
  /** Control Plane could not be reached / answered with an error. The worker
   *  route maps this to a non-2xx status so schedulers alert instead of
   *  mistaking an outage for an empty queue. */
  failure?: { status: number | null; reason: string };
  /** Set when the after() callback could not be registered after a successful
   *  claim — recovery happens via lease expiry (documented, fencing-safe). */
  schedulingFailed?: boolean;
}

/** Timing-safe Bearer CRON_SECRET check shared by GET and POST entries.
 *  Structurally typed (no next/server import) so tests can call it directly. */
export function workerAuthorized(request: { headers: { get(name: string): string | null } }): boolean {
  const secret = process.env.CRON_SECRET;
  if (!secret) return process.env.NODE_ENV !== "production";
  const authHeader = request.headers.get("authorization") || "";
  if (!authHeader.startsWith("Bearer ")) return false;
  const provided = authHeader.slice("Bearer ".length);
  const a = Buffer.from(provided);
  const b = Buffer.from(secret);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function buildAdapter(spec: ReviewJobSpec): ProviderReviewAdapter {
  switch (spec.provider) {
    case "GITHUB": return createGithubAdapter(spec);
    case "GITLAB": return createGitLabAdapter(spec);
    case "AZURE_DEVOPS": return createAzureAdapter(spec);
  }
}

export interface DispatchOptions {
  /** Test seam — overrides the provider adapter factory (production uses the
   *  real per-provider adapters). */
  adapterFactory?: (spec: ReviewJobSpec) => ProviderReviewAdapter;
  /** Epoch ms when the HTTP invocation started — the soft deadline of the
   *  review is measured from here, not from when the runner begins. */
  invocationStartedAt?: number;
  /** Test seam — overrides the claim call. */
  claim?: () => Promise<ReviewJobClaim>;
}

const GIT_SHA = /^[0-9a-f]{40}$/i;

function specFromRun(run: NonNullable<ReviewJobClaim["run"]>): ReviewJobSpec {
  const jobPayload = (run.jobPayload ?? {}) as Record<string, unknown>;
  // The head used for the stale-revision check is ONLY a real provider head:
  // the webhook's provisionalRevision, or `run.revision` when it is a git
  // sha. After canonical binding `run.revision` holds the revision
  // FINGERPRINT (a sha256 of the diff) — comparing that with the provider
  // head used to supersede perfectly fresh resumed runs ("stale_revision").
  const provisional = typeof jobPayload.provisionalRevision === "string" ? jobPayload.provisionalRevision : "";
  const headSha = provisional || (run.revision && GIT_SHA.test(run.revision) ? run.revision : "");
  return {
    provider: (run.provider as ReviewJobSpec["provider"]) ?? "GITHUB",
    repositoryId: run.repositoryId ?? "",
    prNumber: run.prNumber ?? 0,
    headSha,
    eventType: run.eventType,
    traceId: run.traceId,
    jobPayload,
  };
}

/**
 * Claim at most ONE job and hand its execution to `schedule` (the route wraps
 * this with Next.js after()). Returns immediately — never awaits the review.
 * `schedule` receives the runner promise factory; the route's after() keeps
 * the invocation alive until it settles.
 *
 * A Control Plane outage is reported as `ok:false` + `failure` (never as an
 * empty queue) so the route can answer non-2xx.
 */
export async function dispatchNextWorkerJob(
  schedule: (work: () => Promise<void>) => void,
  options: DispatchOptions = {}
): Promise<DispatchResult> {
  const invocationStartedAt = options.invocationStartedAt ?? Date.now();
  const claim = await (options.claim ?? claimNextReviewJob)();
  if (claim.failure) {
    console.error(`[review-worker] control plane failure during claim: ${claim.failure.reason}`);
    return { ok: false, claimed: false, reason: claim.failure.reason, failure: claim.failure };
  }

  if (claim.claimed && claim.kind === "title" && claim.title) {
    return dispatchTitleClaim(claim, schedule, options, invocationStartedAt);
  }

  if (!claim.claimed || !claim.run || !claim.leaseToken || !claim.runId) {
    return { ok: true, claimed: false, reason: claim.reason ?? "empty" };
  }
  const claimedRunId: string = claim.runId;
  const spec = specFromRun(claim.run);

  const work = async (): Promise<void> => {
    try {
      const outcome = await runReviewJob({
        spec,
        adapter: options.adapterFactory ? options.adapterFactory(spec) : buildAdapter(spec),
        runId: claimedRunId,
        initialLease: { runId: claimedRunId, leaseToken: claim.leaseToken!, leaseEpoch: claim.leaseEpoch ?? 0 },
        invocationStartedAt,
      });
      console.info(`[review-worker] job ${claimedRunId} (${spec.provider} PR #${spec.prNumber}): ${outcome.status}${outcome.reason ? ` (${outcome.reason})` : ""}`);
    } catch (error) {
      // The runner finalizes recoverable states internally; an escape here
      // means the lease expires and cron re-claims the job (checkpoints kept).
      console.error(`[review-worker] unhandled job ${claimedRunId} error:`, error instanceof Error ? error.message : error);
    }
  };

  try {
    schedule(work);
  } catch (error) {
    // Claim succeeded but scheduling failed — do NOT run inline (that would
    // defeat the fast ack) and do NOT bypass fencing. The fresh lease keeps
    // the job single-owner; expiry makes it reclaimable by the next cron tick.
    console.error(`[review-worker] scheduling FAILED for job ${claimedRunId} — recoverable via lease expiry:`, error instanceof Error ? error.message : error);
    return { ok: true, claimed: true, runId: claimedRunId, claimedKind: claim.kind, schedulingFailed: true };
  }

  return { ok: true, claimed: true, runId: claimedRunId, claimedKind: claim.kind };
}

/** A due PR-title operation (scheduled AI retry / pending provider update). */
function dispatchTitleClaim(
  claim: ReviewJobClaim,
  schedule: (work: () => Promise<void>) => void,
  options: DispatchOptions,
  invocationStartedAt: number
): DispatchResult {
  const title = claim.title!;
  const run = title.run;
  const spec = specFromRun({
    provider: run.provider,
    repositoryId: run.repositoryId ?? title.repositoryId,
    prNumber: run.prNumber ?? title.prNumber,
    eventType: run.eventType,
    revision: run.revision,
    jobPayload: run.jobPayload,
    traceId: run.traceId,
  });

  const work = async (): Promise<void> => {
    try {
      const adapter = options.adapterFactory ? options.adapterFactory(spec) : buildAdapter(spec);
      if (!adapter.title) {
        // Titles are disabled for this provider/project — close the operation
        // so it is never claimed again.
        await recordTitleOutcome({ titleOperationId: title.titleOperationId, claimToken: title.claimToken, outcome: "skipped_unchanged", error: "title updates disabled" });
        return;
      }
      const result = await processTitleOperation({
        claim: title,
        ops: adapter.title,
        deadlineAt: invocationStartedAt + timeBudgetMs(),
      });
      console.info(`[review-worker] title ${title.titleOperationId} (${spec.provider} PR #${spec.prNumber}): ${result}`);
    } catch (error) {
      console.error(`[review-worker] unhandled title ${title.titleOperationId} error:`, error instanceof Error ? error.message : error);
    }
  };

  try {
    schedule(work);
  } catch (error) {
    console.error(`[review-worker] scheduling FAILED for title ${title.titleOperationId} — recoverable via claim expiry:`, error instanceof Error ? error.message : error);
    return { ok: true, claimed: true, claimedKind: "title", schedulingFailed: true };
  }
  return { ok: true, claimed: true, claimedKind: "title" };
}

/** Control Plane failure → HTTP status. 500 when this worker is not
 *  configured, 502 when the Control Plane is unreachable or errors. */
function failureStatus(reason: string | undefined): number {
  return reason === "not_configured" ? 500 : 502;
}

/**
 * Framework-free request handler behind /api/review-worker (GET and POST).
 * Returns the HTTP status + JSON body so it can be unit-tested without Next.
 *
 *   401  bad/missing bearer secret
 *   200  { ok, claimed, ... }            (probe: { ok:true, probe:true })
 *   500  worker not configured / internal error
 *   502  Control Plane unreachable or erroring — NEVER reported as an empty
 *        queue, so schedulers and the dispatcher alert on it
 */
export async function handleWorkerRequest(
  request: { headers: { get(name: string): string | null } },
  schedule: (work: () => Promise<void>) => void,
  options: DispatchOptions = {}
): Promise<{ status: number; body: Record<string, unknown> }> {
  const invocationStartedAt = options.invocationStartedAt ?? Date.now();
  if (!workerAuthorized(request)) return { status: 401, body: { error: "Unauthorized" } };
  if (process.env.WORKER_DISABLED === "1") {
    return { status: 200, body: { ok: true, claimed: false, reason: "worker_disabled" } };
  }
  // Enrollment probe (Control Plane → Data Plane): proves the URL is this
  // worker and the shared secret was accepted, WITHOUT claiming any work.
  if (request.headers.get("x-codrevia-probe") === "1") {
    return { status: 200, body: { ok: true, claimed: false, probe: true } };
  }
  let result: DispatchResult;
  try {
    result = await dispatchNextWorkerJob(schedule, { ...options, invocationStartedAt });
  } catch (error) {
    console.error("[review-worker] dispatch failed:", error instanceof Error ? error.message : error);
    return { status: 500, body: { ok: false, claimed: false, reason: "worker_error" } };
  }
  if (!result.ok) {
    return {
      status: failureStatus(result.failure?.reason),
      body: { ok: false, claimed: false, reason: result.reason ?? "control_plane_failure" },
    };
  }
  return { status: 200, body: { ...result } };
}
