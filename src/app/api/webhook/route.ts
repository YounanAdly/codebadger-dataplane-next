// src/app/api/webhook/route.ts
/**
 * GitHub webhook adapter — thin layer that validates, normalizes, and delegates.
 * All GitHub-specific logic lives in src/lib/providers/github.ts.
 * All review logic lives in src/lib/reviewer-core/ai-review.ts.
 *
 * GitHub abandons a delivery after ~10s, but reviews take tens of seconds to
 * minutes. The handler therefore acknowledges immediately (202) and runs the
 * review in the background via after() (waitUntil) — GitHub sees a fast 200
 * while the review completes and reports through the Control Plane.
 */
import { NextRequest, NextResponse, after } from "next/server";
import crypto from "node:crypto";
import { reportRun, reportStructuredReview, reportPrState, checkProjectActive } from "@/lib/control-plane";
import { diffStats, telemetryFindings } from "@/lib/review-telemetry";
import {
  makeOctokit,
  renderComment,
  cleanupOldBotComments,
  postSummary,
  postReview,
  createCheckRun,
  updateCheckRun,
  postCommitComment,
  fetchPrDiff,
  fetchCommitDiff,
} from "@/lib/providers/github";
import {
  getGitLabCredentials,
  fetchMrDiff,
  fetchMrHeadSha,
  postMrSummary,
} from "@/lib/providers/gitlab";
import { executeReview } from "@/lib/reviewer-core/ai-review";
import { loadConfig } from "@/lib/reviewer-core/config";

export const maxDuration = 300; // background reviews can take minutes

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

function isBranchEnabled(branch: string): boolean {
  const env = process.env.ENABLED_BRANCHES || "main,development";
  return env.split(",").map((b) => b.trim()).filter(Boolean).includes(branch);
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
      const startedAt = Date.now();
      after(() =>
        handleGitLabMergeRequest(payload, startedAt).catch((e) =>
          console.error("[webhook] unhandled GitLab merge_request review error:", e)
        )
      );
      return NextResponse.json({ message: "Review queued" }, { status: 202 });
    }
    return NextResponse.json({ message: "Event ignored" });
  }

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
  const startedAt = Date.now();

  if (event === "pull_request") {
    after(() =>
      handlePullRequest(payload, startedAt).catch((e) =>
        console.error("[webhook] unhandled pull_request review error:", e)
      )
    );
    return NextResponse.json({ message: "Review queued" }, { status: 202 });
  }
  if (event === "push") {
    after(() =>
      handlePush(payload, startedAt).catch((e) =>
        console.error("[webhook] unhandled push review error:", e)
      )
    );
    return NextResponse.json({ message: "Push review queued" }, { status: 202 });
  }
  return NextResponse.json({ message: "Event ignored" });
}

async function handlePullRequest(payload: any, startedAt: number) {
  const { action, pull_request, repository } = payload;
  if (action === "closed" && pull_request?.number && repository?.owner?.login && repository?.name) {
    await reportPrState({ provider: "GITHUB", repositoryId: `${repository.owner.login}/${repository.name}`,
      prNumber: pull_request.number, state: pull_request.merged_at ? "merged" : "closed",
      mergedAt: pull_request.merged_at || null });
    return;
  }
  if (!["opened", "synchronize", "reopened"].includes(action)) {
    return NextResponse.json({ message: "Action ignored" });
  }

  const isActive = await checkProjectActive();
  if (!isActive) {
    await reportRun({ eventType: `pull_request.${action}`, prNumber: pull_request.number, status: "skipped", errorMsg: "Project is inactive" });
    return NextResponse.json({ message: "Project inactive — review skipped" });
  }

  try {
    const octokit = await makeOctokit();
    const owner = repository.owner.login;
    const repo = repository.name;
    const prNumber = pull_request.number;

    const diff = await fetchPrDiff(octokit, owner, repo, prNumber);
    const result = await executeReview({ diff, fakePr: pull_request, renderComment });

    await postSummary(octokit, owner, repo, prNumber, result.summaryMd);
    try { await cleanupOldBotComments(octokit, owner, repo, prNumber); } catch (e: any) { console.warn(`[review] cleanup failed: ${e.message}`); }
    await postReview(octokit, owner, repo, prNumber, pull_request.head.sha, result.comments);

    // Auto-title: rename the PR to reflect the actual changes. Only on
    // "opened" (never fight the author on later pushes) and only when the
    // AI produced a meaningfully different title. Best-effort — a failed
    // rename must never fail the review.
    if (action === "opened" && result.suggestedPrTitle && result.suggestedPrTitle !== pull_request.title) {
      try {
        const config = await loadConfig();
        if (config.autoUpdatePrTitle) {
          await octokit.rest.pulls.update({ owner, repo, pull_number: prNumber, title: result.suggestedPrTitle });
          console.log(`[review] PR title updated to: "${result.suggestedPrTitle}"`);
        }
      } catch (e: any) {
        console.warn(`[review] could not update PR title: ${e.message}`);
      }
    }

    const structured = await reportStructuredReview({
      provider: "GITHUB", repositoryId: `${owner}/${repo}`, prNumber,
      revision: pull_request.head.sha, eventType: `pull_request.${action}`,
      verdict: result.verdict, durationMs: Date.now() - startedAt,
      author: {
        id: String(pull_request.user?.id || pull_request.user?.login || "unknown"),
        displayName: pull_request.user?.login || "unknown",
        isBot: pull_request.user?.type === "Bot" || /\[bot\]$/i.test(pull_request.user?.login || ""),
      },
      ...diffStats(diff), prState: pull_request.state || "open", mergedAt: pull_request.merged_at || null,
      findings: telemetryFindings(result.allFindings),
    });
    if (!structured) await reportRun({ eventType: `pull_request.${action}`, prNumber, verdict: result.verdict, findings: result.allFindings.length, durationMs: Date.now() - startedAt, status: "success" });
    return NextResponse.json({ message: "Review posted", scanner: result.scannerFindings.length, ai: result.aiResult.findings?.length || 0, verdict: result.verdict });
  } catch (err: any) {
    await reportRun({ eventType: `pull_request.${action}`, prNumber: payload.pull_request?.number ?? null, durationMs: Date.now() - startedAt, status: "failed", errorMsg: String(err.message || err).slice(0, 2000) });
    return NextResponse.json({ message: err.message }, { status: 500 });
  }
}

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

      const result = await executeReview({ diff: limitedDiff, fakePr, renderComment });

      for (const c of result.allFindings.filter((f) => f.file && !f.file.startsWith("("))) {
        await postCommitComment(octokit, owner, repo, headSha, c.file, c.line, renderComment(c));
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

/**
 * GitLab merge_request webhook — mirrors handlePullRequest: review on
 * open/reopen/update, report closed/merged state, then report the structured
 * result back to the Control Plane.
 */
async function handleGitLabMergeRequest(payload: any, startedAt: number) {
  const mr = payload.object_attributes;
  const project = payload.project;
  if (!mr?.iid || !project?.id) return;
  const action: string = mr.action || "open";
  const repositoryId = String(project.id);

  // State transitions never trigger a review — just sync PR state upstream.
  if (action === "close" || action === "merge") {
    await reportPrState({
      provider: "GITLAB", repositoryId, prNumber: mr.iid,
      state: action === "merge" ? "merged" : "closed",
      mergedAt: action === "merge" ? (mr.updated_at || mr.updatedAt || null) : null,
    });
    return;
  }
  if (!["open", "reopen", "update"].includes(action)) {
    return; // approved/unapproved/other actions are not reviews
  }

  const isActive = await checkProjectActive();
  if (!isActive) {
    await reportRun({ eventType: `merge_request.${action}`, prNumber: mr.iid, status: "skipped", errorMsg: "Project is inactive" });
    return;
  }

  try {
    const creds = await getGitLabCredentials();
    const author = payload.user || {};

    // Head SHA for revision dedupe — the payload carries the MR's last commit.
    let revision: string = mr.last_commit?.id || "";
    if (!revision) {
      try {
        revision = await fetchMrHeadSha(creds, repositoryId, mr.iid);
      } catch (e: any) {
        console.warn("[gitlab] head sha fetch failed:", e.message);
      }
    }

    const diff = await fetchMrDiff(creds, repositoryId, mr.iid);
    const limitedDiff = diff.length > 50000 ? diff.slice(0, 50000) + "\n\n[...truncated...]" : diff;

    const fakePr = {
      title: mr.title || `MR !${mr.iid}`,
      user: { login: author.username || author.name || "unknown" },
      body: mr.description || "",
    };
    const result = await executeReview({ diff: limitedDiff, fakePr, renderComment });

    await postMrSummary(creds, repositoryId, mr.iid, result.summaryMd);

    const structured = await reportStructuredReview({
      provider: "GITLAB", repositoryId, prNumber: mr.iid,
      revision: revision || `mr-${mr.iid}`, eventType: `merge_request.${action}`,
      verdict: result.verdict, durationMs: Date.now() - startedAt,
      author: {
        id: String(author.id ?? author.username ?? "unknown"),
        displayName: author.name || author.username || "unknown",
        isBot: /\[bot\]$/i.test(author.username || "") || /bot$/i.test(author.username || ""),
      },
      ...diffStats(diff), prState: "open", mergedAt: null,
      findings: telemetryFindings(result.allFindings),
    });
    if (!structured) {
      await reportRun({ eventType: `merge_request.${action}`, prNumber: mr.iid, verdict: result.verdict, findings: result.allFindings.length, durationMs: Date.now() - startedAt, status: "success" });
    }
    console.log(`[gitlab] MR !${mr.iid} reviewed: verdict=${result.verdict}, findings=${result.allFindings.length}`);
  } catch (err: any) {
    await reportRun({ eventType: `merge_request.${action || "open"}`, prNumber: mr.iid ?? null, durationMs: Date.now() - startedAt, status: "failed", errorMsg: String(err.message || err).slice(0, 2000) });
  }
}
