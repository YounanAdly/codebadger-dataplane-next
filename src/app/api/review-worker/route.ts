// src/app/api/review-worker/route.ts
/**
 * Cron recovery worker — Vercel cron invokes this endpoint via GET with
 * `Authorization: Bearer CRON_SECRET` (documented behavior); POST is retained
 * for local/manual invocation with the same secret. One job claimed per
 * invocation; the advisory-lock-guarded claim on the control plane makes
 * concurrent invocations safe.
 *
 * WORKER_DISABLED=1 turns every invocation into a no-op (rollback lever).
 */
import { NextRequest, NextResponse } from "next/server";
import crypto from "node:crypto";
import { claimNextReviewJob } from "@/lib/control-plane";
import { runReviewJob, type ProviderReviewAdapter, type ReviewJobSpec } from "@/lib/review-jobs/runner";
import { createGithubAdapter } from "@/lib/review-jobs/github-job";
import { createGitLabAdapter } from "@/lib/review-jobs/gitlab-job";
import { createAzureAdapter } from "@/lib/review-jobs/azure-job";

export const maxDuration = 800;

function authorized(request: NextRequest): boolean {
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

async function processOne(): Promise<NextResponse> {
  if (process.env.WORKER_DISABLED === "1") {
    return NextResponse.json({ claimed: false, reason: "worker_disabled" });
  }
  const claim = await claimNextReviewJob();
  if (!claim.claimed || !claim.run || !claim.leaseToken || !claim.runId) {
    return NextResponse.json({ claimed: false, reason: claim.reason ?? "empty" });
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

  const outcome = await runReviewJob({
    spec,
    adapter: buildAdapter(spec),
    runId: claimedRunId,
    initialLease: { runId: claimedRunId, leaseToken: claim.leaseToken, leaseEpoch: claim.leaseEpoch ?? 0 },
  });
  return NextResponse.json({ claimed: true, runId: claimedRunId, outcome });
}

/** Vercel cron entry (GET + Bearer CRON_SECRET). */
export async function GET(request: NextRequest) {
  if (!authorized(request)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return processOne();
}

/** Manual/local invocation with the same secret. */
export async function POST(request: NextRequest) {
  if (!authorized(request)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return processOne();
}
