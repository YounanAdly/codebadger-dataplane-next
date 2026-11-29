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
import { claimNextReviewJob } from "../control-plane.ts";
import { runReviewJob, type ProviderReviewAdapter, type ReviewJobSpec } from "./runner.ts";
import { createGithubAdapter } from "./github-job.ts";
import { createGitLabAdapter } from "./gitlab-job.ts";
import { createAzureAdapter } from "./azure-job.ts";

export interface DispatchResult {
  ok: boolean;
  claimed: boolean;
  runId?: string;
  reason?: string;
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
}

/**
 * Claim at most ONE job and hand its execution to `schedule` (the route wraps
 * this with Next.js after()). Returns immediately — never awaits the review.
 * `schedule` receives the runner promise factory; the route's after() keeps
 * the invocation alive until it settles.
 */
export async function dispatchNextWorkerJob(
  schedule: (work: () => Promise<void>) => void,
  options: DispatchOptions = {}
): Promise<DispatchResult> {
  const claim = await claimNextReviewJob();
  if (!claim.claimed || !claim.run || !claim.leaseToken || !claim.runId) {
    return { ok: true, claimed: false, reason: claim.reason ?? "empty" };
  }
  const claimedRunId: string = claim.runId;

  const run = claim.run;
  const jobPayload = (run.jobPayload ?? {}) as Record<string, unknown>;
  const spec: ReviewJobSpec = {
    provider: (run.provider as ReviewJobSpec["provider"]) ?? "GITHUB",
    repositoryId: run.repositoryId ?? "",
    prNumber: run.prNumber ?? 0,
    headSha: (jobPayload.provisionalRevision as string | undefined) ?? run.revision ?? "",
    eventType: run.eventType,
    traceId: run.traceId,
    jobPayload,
  };

  const work = async (): Promise<void> => {
    try {
      const outcome = await runReviewJob({
        spec,
        adapter: options.adapterFactory ? options.adapterFactory(spec) : buildAdapter(spec),
        runId: claimedRunId,
        initialLease: { runId: claimedRunId, leaseToken: claim.leaseToken!, leaseEpoch: claim.leaseEpoch ?? 0 },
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
    return { ok: true, claimed: true, runId: claimedRunId, schedulingFailed: true };
  }

  return { ok: true, claimed: true, runId: claimedRunId };
}
