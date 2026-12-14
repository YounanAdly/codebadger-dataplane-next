// src/app/api/webhook/route.ts
/**
 * GitHub + GitLab webhook adapter — thin layer that validates, registers a
 * DURABLE review job (before the acknowledgment), and delegates to the shared
 * review-job runner inside after() (waitUntil).
 *
 * The platform sees a fast 200/202 while the review runs under lease/fencing
 * with checkpoint/resume; a job whose background execution never starts is
 * recovered by the cron worker. Enqueue failure is fail-closed (503) so no
 * delivery is acknowledged without persistence.
 *
 * All review/publish logic lives in src/lib/review-jobs/* and
 * src/lib/reviewer-core/ai-review.ts.
 */
import { NextRequest, NextResponse, after } from "next/server";
import crypto from "node:crypto";
import { reportPrState, reportRun, checkProjectActive, registerReviewJob, sendReviewAlert } from "@/lib/control-plane";
import { runReviewJob, type ReviewJobSpec } from "@/lib/review-jobs/runner";
import { createGithubAdapter } from "@/lib/review-jobs/github-job";
import { createGitLabAdapter } from "@/lib/review-jobs/gitlab-job";
import {
  makeOctokit, renderComment, createCheckRun, updateCheckRun, postCommitComment, fetchCommitDiff,
} from "@/lib/providers/github";
import { executeReview } from "@/lib/reviewer-core/ai-review";

// Temporary Hobby cap (300s max on Hobby); restore 800 on Pro/dedicated.
export const maxDuration = 300;

const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || "";

function isAuthConfigured(): boolean {
  return process.env.NODE_ENV !== "production" || !!WEBHOOK_SECRET;
}

function verifySignature(rawBody: string, signature: string): boolean {
  if (!WEBHOOK_SECRET) return process.env.NODE_ENV !== "production";
  const hmac = crypto.createHmac("sha256", WEBHOOK_SECRET);
  const digest = `sha256=${hmac.update(rawBody).digest("hex")}`;
  const a = Buffer.from(digest);
  const b = Buffer.from(signature);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/**
 * GitLab deliveries authenticate with the plain hook secret in the
 * X-Gitlab-Token header (constant-time compare) — no HMAC, unlike GitHub.
 */
function verifyGitLabToken(tokenHeader: string): boolean {
  if (!WEBHOOK_SECRET) return process.env.NODE_ENV !== "production";
  const a = Buffer.from(tokenHeader);
  const b = Buffer.from(WEBHOOK_SECRET);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isBranchEnabled(branch: string): boolean {
  const env = process.env.ENABLED_BRANCHES || "main,development";
  return env.split(",").map((b) => b.trim()).filter(Boolean).includes(branch);
}

function safeErrorSummary(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.replace(/([?&]key=)[^&\s"']+/gi, "$1[REDACTED]").slice(0, 2_000);
}

/** Register the durable job with short retries; fail-closed on total failure. */
async function registerWithRetry(spec: ReviewJobSpec): Promise<string> {
  let lastError: unknown = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const registered = await registerReviewJob({
        ...spec,
        jobPayload: spec.jobPayload ?? {},
        provisionalRevision: spec.headSha || "unresolved",
      });
      if (registered) return registered.runId;
      lastError = new Error("control plane not configured");
    } catch (error) {
      lastError = error;
    }
    if (attempt < 3) await new Promise((resolve) => setTimeout(resolve, attempt * 1000));
  }
  throw lastError instanceof Error ? lastError : new Error("registration failed");
}

async function enqueueReviewJob(
  spec: ReviewJobSpec,
  context: { source: string; prLabel: string }
): Promise<NextResponse> {
  let runId: string;
  try {
    runId = await registerWithRetry(spec);
  } catch (error) {
    const message = safeErrorSummary(error);
    console.error(`[${context.source}] DURABLE ENQUEUE FAILED for ${context.prLabel}: ${message}`);
    void sendReviewAlert(`Durable enqueue failed for ${context.prLabel}`, { provider: spec.provider, error: message.slice(0, 300) });
    return NextResponse.json({ error: "Job registration unavailable — redeliver", detail: message.slice(0, 300) }, { status: 503 });
  }
  const invocationStartedAt = Date.now();
  after(async () => {
    try {
      const adapter = spec.provider === "GITHUB" ? createGithubAdapter(spec) : createGitLabAdapter(spec);
      const outcome = await runReviewJob({ spec, adapter, runId, invocationStartedAt });
      console.info(`[${context.source}] job settled runId=${runId} ${context.prLabel}: ${outcome.status}${outcome.reason ? ` reason=${outcome.reason}` : ""}`);
    } catch (error) {
      const errorName = error instanceof Error ? error.name : "UnknownError";
      console.error(`[${context.source}] review escaped runId=${runId} ${context.prLabel} phase=runner outcome=unknown errorName=${errorName}`);
    }
  });
  return NextResponse.json({ message: "Review queued", runId }, { status: 202 });
}

export async function POST(req: NextRequest) {
  const rawBody = await req.text();

  // GitLab dispatch — must run before the GitHub HMAC check, because GitLab
  // deliveries carry no X-Hub-Signature-256 and would be rejected outright.
  const gitlabTokenHeader = req.headers.get("x-gitlab-token");
  if (gitlabTokenHeader !== null) {
    if (!isAuthConfigured()) {
      return NextResponse.json({ message: "Webhook authentication not configured" }, { status: 401 });
    }
    if (!verifyGitLabToken(gitlabTokenHeader)) {
      return NextResponse.json({ message: "Invalid token" }, { status: 401 });
    }

    let payload: any;
    try {
      payload = JSON.parse(rawBody);
    } catch {
      return NextResponse.json({ message: "Cannot parse body JSON" }, { status: 400 });
    }

    if (payload?.object_kind === "merge_request") {
      const mr = payload.object_attributes;
      const project = payload.project;
      if (!mr?.iid || !project?.id) return NextResponse.json({ message: "Event ignored" });
      const action: string = mr.action || "open";
      const repositoryId = String(project.id);
      const traceId = crypto.randomUUID();

      // State transitions never trigger a review — sync PR state upstream.
      if (action === "close" || action === "merge") {
        await reportPrState({
          provider: "GITLAB", repositoryId, prNumber: mr.iid,
          state: action === "merge" ? "merged" : "closed",
          mergedAt: action === "merge" ? (mr.updated_at || mr.updatedAt || null) : null,
        });
        return NextResponse.json({ message: "State synced" });
      }
      if (!["open", "reopen", "update"].includes(action)) {
        return NextResponse.json({ message: "Event ignored" });
      }

      const isActive = await checkProjectActive();
      if (!isActive) {
        await reportRun({ eventType: `merge_request.${action}`, prNumber: mr.iid, status: "skipped", errorMsg: "Project is inactive" });
        return NextResponse.json({ message: "Project inactive — review skipped" });
      }

      const spec: ReviewJobSpec = {
        provider: "GITLAB",
        repositoryId,
        prNumber: mr.iid,
        headSha: mr.last_commit?.id || "",
        eventType: `merge_request.${action}`,
        traceId,
        jobPayload: {
          title: mr.title || `MR !${mr.iid}`,
          description: (mr.description || "").slice(0, 2000),
          authorDisplayName: payload.user?.name || payload.user?.username || "unknown",
          authorId: String(payload.user?.id ?? payload.user?.username ?? "unknown"),
          provisionalRevision: mr.last_commit?.id || "unresolved",
        },
      };
      return enqueueReviewJob(spec, { source: "gitlab-webhook", prLabel: `MR !${mr.iid}` });
    }
    return NextResponse.json({ message: "Event ignored" });
  }

  // ── GitHub dispatch ──
  const signature = req.headers.get("x-hub-signature-256") || "";
  if (!isAuthConfigured()) {
    return NextResponse.json({ message: "Webhook authentication not configured" }, { status: 401 });
  }
  if (!verifySignature(rawBody, signature)) {
    return NextResponse.json({ message: "Invalid signature" }, { status: 401 });
  }

  let payload: any;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    return NextResponse.json({ message: "Cannot parse body JSON" }, { status: 400 });
  }

  const event = req.headers.get("x-github-event");

  if (event === "pull_request") {
    const { action, pull_request, repository } = payload;
    if (action === "closed" && pull_request?.number && repository?.owner?.login && repository?.name) {
      await reportPrState({ provider: "GITHUB",
        repositoryId: `${repository.owner.login}/${repository.name}`,
        prNumber: pull_request.number,
        state: pull_request.merged_at ? "merged" : "closed",
        mergedAt: pull_request.merged_at || null });
      return NextResponse.json({ message: "State synced" });
    }
    if (!["opened", "synchronize", "reopened"].includes(action)) {
      return NextResponse.json({ message: "Action ignored" });
    }
    const isActive = await checkProjectActive();
    if (!isActive) {
      await reportRun({ eventType: `pull_request.${action}`, prNumber: pull_request?.number, status: "skipped", errorMsg: "Project is inactive" });
      return NextResponse.json({ message: "Project inactive — review skipped" });
    }
    const spec: ReviewJobSpec = {
      provider: "GITHUB",
      repositoryId: `${repository.owner.login}/${repository.name}`,
      prNumber: pull_request.number,
      headSha: pull_request.head?.sha || "",
      eventType: `pull_request.${action}`,
      traceId: crypto.randomUUID(),
      jobPayload: {
        owner: repository.owner.login,
        repo: repository.name,
        title: pull_request.title || `PR #${pull_request.number}`,
        description: (pull_request.body || "").slice(0, 2000),
        authorDisplayName: pull_request.user?.login || "unknown",
        authorId: String(pull_request.user?.id || pull_request.user?.login || "unknown"),
        prState: pull_request.state || "open",
        provisionalRevision: pull_request.head?.sha || "unresolved",
      },
    };
    return enqueueReviewJob(spec, { source: "webhook", prLabel: `PR #${pull_request.number}` });
  }

  if (event === "push") {
    // Push reviews stay on the existing single-batch flow (outside the
    // checkpoint/job lifecycle — documented capability difference, V5.1 §8).
    return handlePush(payload, Date.now());
  }
  return NextResponse.json({ message: "Event ignored" });
}

/**
 * GitHub push review — unchanged single-batch flow (reportRun-only; no job
 * row, no checkpoints). Truncated to 50K chars exactly as before.
 */
async function handlePush(payload: any, startedAt: number) {
  const { ref, after: headSha, repository } = payload;
  const branchName = ref.replace("refs/heads/", "");

  if (!isBranchEnabled(branchName)) {
    await reportRun({ eventType: "push", status: "skipped", errorMsg: `Branch ${branchName} not enabled` });
    return NextResponse.json({ message: `Branch ${branchName} not enabled` });
  }

  const isActive = await checkProjectActive();
  if (!isActive) {
    await reportRun({ eventType: "push", status: "skipped", errorMsg: "Project is inactive" });
    return NextResponse.json({ message: "Project inactive — review skipped" });
  }

  try {
    const octokit = await makeOctokit();
    const owner = repository.owner.login;
    const repo = repository.name;
    const checkRunId = await createCheckRun(octokit, owner, repo, headSha);

    try {
      const diff = await fetchCommitDiff(octokit, owner, repo, headSha);
      const fakePr = { title: `Push to ${branchName}`, user: { login: payload.pusher?.name || "unknown" }, body: payload.commits?.map((c: any) => `- ${c.message}`).join("\n") || "" };
      const limitedDiff = diff.length > 50000 ? diff.slice(0, 50000) + "\n\n[...truncated...]" : diff;

      const result = await executeReview({
        diff: limitedDiff, fakePr, renderComment,
        reportScope: { revision: headSha, partial: limitedDiff !== diff },
      });

      for (const c of result.comments) {
        await postCommitComment(octokit, owner, repo, headSha, c.file, c.line, c.body);
      }

      const conclusion = result.verdict === "request_changes" ? "failure" : "success";
      await updateCheckRun(octokit, owner, repo, checkRunId, conclusion, {
        title: conclusion === "failure" ? `🛑 ${result.allFindings.length} issue(s) found` : "✅ No blocking issues",
        summary: result.summaryMd,
        text: result.allFindings.map((f) => `**${f.severity.toUpperCase()}** — ${f.file}:${f.line} — ${f.title}`).join("\n\n") || "No findings.",
      });

      await reportRun({ eventType: "push", verdict: result.verdict, findings: result.allFindings.length, durationMs: Date.now() - startedAt, status: "success" });
      return NextResponse.json({ message: "Commit reviewed", findings: result.allFindings.length, conclusion });
    } catch (innerErr: any) {
      await updateCheckRun(octokit, owner, repo, checkRunId, "neutral", { title: "Review could not complete", summary: innerErr.message, text: "The AI reviewer encountered an error." });
      throw innerErr;
    }
  } catch (err: any) {
    await reportRun({ eventType: "push", durationMs: Date.now() - startedAt, status: "failed", errorMsg: String(err.message || err).slice(0, 2000) });
    return NextResponse.json({ message: err.message }, { status: 500 });
  }
}
