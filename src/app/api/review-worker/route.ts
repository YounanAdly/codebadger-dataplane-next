// src/app/api/review-worker/route.ts
/**
 * Cron recovery worker — thin HTTP dispatcher. External schedulers (e.g.
 * cron-job.org) invoke it via GET with `Authorization: Bearer CRON_SECRET`;
 * POST is retained for local/manual invocation with the same secret.
 *
 * The handler claims at most ONE job (atomic on the control plane) and hands
 * execution to Next.js `after()` (waitUntil) — the HTTP response returns in
 * 1–2 seconds while the review continues in the same Vercel Function
 * invocation, subject only to maxDuration. External-scheduler connection
 * termination does not affect the registered callback.
 *
 * Temporary Hobby limits: maxDuration = 300 (revert to 800 on the dedicated
 * server, together with REVIEW_TIME_BUDGET_MS). WORKER_DISABLED=1 no-ops.
 */
import { NextRequest, NextResponse } from "next/server";
import { after } from "next/server";
import { handleWorkerRequest } from "@/lib/review-jobs/worker-dispatcher";

// Temporary Hobby cap (300s max on Hobby); restore 800 on Pro/dedicated.
export const maxDuration = 300;

async function handle(request: NextRequest): Promise<NextResponse> {
  const { status, body } = await handleWorkerRequest(request, (work) => {
    // Registered BEFORE the response is sent — waitUntil keeps this invocation
    // alive until the review settles, independently of the caller's socket.
    after(() => work());
  });
  return NextResponse.json(body, { status });
}

/** Vercel-cron-compatible entry (GET + Bearer CRON_SECRET) — also the target
 *  of the external scheduler / dispatcher. */
export async function GET(request: NextRequest) {
  return handle(request);
}

/** Manual/local invocation with the same secret. */
export async function POST(request: NextRequest) {
  return handle(request);
}
