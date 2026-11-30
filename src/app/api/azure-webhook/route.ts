// src/app/api/azure-webhook/route.ts
/**
 * Azure DevOps webhook — durable job registration BEFORE acknowledgment
 * (V5.1): a queued job row always exists even if the background execution
 * never starts, so cron recovers it. The review itself runs in after()
 * (waitUntil) via the shared review-job runner.
 *
 * Enqueue failure = fail-closed 503 (never 200 without persistence), with an
 * optional ALERT_WEBHOOK_URL notification; Azure re-delivers failed webhooks,
 * and the runbook documents manual redelivery.
 */
import { NextRequest, NextResponse, after } from "next/server";
import crypto from "node:crypto";
import { getAzureDevOpsToken, registerReviewJob, sendReviewAlert } from "@/lib/control-plane";
import { runReviewJob } from "@/lib/review-jobs/runner";
import { createAzureAdapter, setPrStatus } from "@/lib/review-jobs/azure-job";
import type { ReviewJobSpec } from "@/lib/review-jobs/runner";

// Temporary Hobby cap (300s max on Hobby); restore 800 on Pro/dedicated.
export const maxDuration = 300;

const AZURE_WEBHOOK_USER = process.env.AZURE_WEBHOOK_USER || "";
const AZURE_WEBHOOK_PASS = process.env.AZURE_WEBHOOK_PASS || "";
const API_VERSION = "7.1-preview.1";
const ENABLED_BRANCHES = (process.env.ENABLED_BRANCHES || "main,development")
  .split(",")
  .map((b) => b.trim())
  .filter(Boolean);

let adoAuth: { header: string; organization: string } = { header: "", organization: process.env.AZURE_DEVOPS_ORG || "" };

function repoUrl(project: string, repoId: string): string {
  return `https://dev.azure.com/${adoAuth.organization}/${encodeURIComponent(project)}/_apis/git/repositories/${repoId}`;
}

async function postPrThread(project: string, repoId: string, prId: number, content: string): Promise<void> {
  await fetch(`${repoUrl(project, repoId)}/pullRequests/${prId}/threads?api-version=${API_VERSION}`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json", authorization: adoAuth.header },
    body: JSON.stringify({ comments: [{ parentCommentId: 0, content, commentType: 1 }], status: 1 }),
  });
}

async function setPrStatusPill(project: string, repoId: string, prId: number, state: string, description: string): Promise<void> {
  await fetch(`${repoUrl(project, repoId)}/pullRequests/${prId}/statuses?api-version=${API_VERSION}`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json", authorization: adoAuth.header },
    body: JSON.stringify({ state, description, context: { name: "codebadger-ai-review", genre: "continuous-integration" } }),
  });
}

function branchNameHelp(branch: string): string {
  return [
    `🛑 **Invalid source branch name**: \`${branch}\``,
    ``,
    `**Required format**:`,
    `- \`<page>\`  →  \`login\``,
    `- \`<module>/<sub-module>\`  →  \`services/noc\``,
    ``,
    `**Examples**: \`login\`, \`dashboard\`, \`services/noc\``,
    ``,
    `Please rename your branch and re-open the PR.`,
    ``,
    `🛡️ _${BOT_NAME_SAFE} — branch policy_`,
  ].join("\n");
}
const BOT_NAME_SAFE = process.env.BOT_NAME || "CodeBadger";

function isValidBranchName(branch: string): boolean {
  if (!branch) return false;
  if (/^(main|development|master|HEAD)$/.test(branch)) return true;
  if (/^(release|hotfix|test)\/.+$/.test(branch)) return true;
  return /^[a-z0-9-]+(\/[a-z0-9-]+)?$/.test(branch);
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

export async function POST(req: NextRequest) {
  // فشل مغلق (fail-closed): في الإنتاج يجب ضبط AZURE_WEBHOOK_USER/PASS.
  if (process.env.NODE_ENV === "production" && (!AZURE_WEBHOOK_USER || !AZURE_WEBHOOK_PASS)) {
    console.error("[azure-webhook] rejected: basic auth credentials not configured (production is fail-closed)");
    return NextResponse.json({ error: "Webhook authentication not configured" }, { status: 401 });
  }
  if (AZURE_WEBHOOK_USER && AZURE_WEBHOOK_PASS) {
    const auth = req.headers.get("authorization") || "";
    const expected = "Basic " + Buffer.from(`${AZURE_WEBHOOK_USER}:${AZURE_WEBHOOK_PASS}`).toString("base64");
    const a = Buffer.from(auth);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return NextResponse.json({ error: "unauthorized" }, { status: 401 });
    }
  }

  let payload: any;
  try {
    payload = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }

  const eventType = payload.eventType || "";
  if (!/^git\.pullrequest\.(created|updated)$/.test(eventType)) {
    return NextResponse.json({ ok: true, ignored: eventType || "unknown" });
  }

  const resource = payload.resource || {};
  const project = resource.repository?.project?.name;
  const repoId = resource.repository?.id;
  const prId = resource.pullRequestId;
  const targetBranch = (resource.targetRefName || "").replace("refs/heads/", "");
  const sourceBranch = (resource.sourceRefName || "").replace("refs/heads/", "");
  const title = resource.title || "(no title)";
  const description = resource.description || "";
  const author = resource.createdBy?.displayName || resource.createdBy?.uniqueName || "unknown";

  if (!project || !repoId || !prId) {
    return NextResponse.json({ error: "malformed webhook — missing project/repoId/prId" }, { status: 400 });
  }
  if (resource.status === "completed" || resource.status === "abandoned") {
    const { reportPrState } = await import("@/lib/control-plane");
    await reportPrState({ provider: "AZURE_DEVOPS", repositoryId: String(repoId), prNumber: Number(prId),
      state: resource.status, mergedAt: resource.status === "completed" ? resource.closedDate || null : null });
    return NextResponse.json({ ok: true, state: resource.status });
  }
  if (!ENABLED_BRANCHES.includes(targetBranch)) {
    return NextResponse.json({ ok: true, skipped: `target ${targetBranch} not enabled` });
  }

  // Credentials resolve BEFORE the ack — no ack without a review capability.
  const resolved = await getAzureDevOpsToken();
  if (!resolved) {
    console.error("[azure-webhook] rejected: no Azure credentials available");
    return NextResponse.json({ error: "Azure credentials not configured" }, { status: 401 });
  }
  adoAuth = { header: resolved.authHeader, organization: resolved.organization };

  if (!isValidBranchName(sourceBranch)) {
    try {
      await postPrThread(project, repoId, prId, branchNameHelp(sourceBranch));
      await setPrStatusPill(project, repoId, prId, "failed", `🛑 Invalid branch name: ${sourceBranch}`);
    } catch (e: any) {
      console.warn(`[azure-webhook] branch-policy comment failed: ${e.message}`);
    }
    return NextResponse.json({ ok: false, rejected: "invalid-branch-name", branch: sourceBranch });
  }

  const headSha = resource.lastMergeSourceCommit?.commitId || resource.sourceRefCommit?.commitId || "";
  const spec: ReviewJobSpec = {
    provider: "AZURE_DEVOPS",
    repositoryId: String(repoId),
    prNumber: Number(prId),
    headSha,
    eventType,
    traceId: crypto.randomUUID(),
    jobPayload: {
      projectName: project,
      title,
      description: description.slice(0, 2000),
      authorDisplayName: author,
      authorId: String(resource.createdBy?.id || author),
      sourceBranch,
      targetBranch,
      prState: resource.status || "active",
      provisionalRevision: headSha || "unresolved",
    },
  };

  // Set the pending pill inline (fast) — the worker updates it at publish.
  try {
    await setPrStatusPill(project, repoId, prId, "pending", `🛡️ ${BOT_NAME_SAFE} — queued…`);
  } catch (e: any) {
    console.warn(`[azure-webhook] pending status failed: ${e.message}`);
  }

  // ── Durable registration BEFORE the acknowledgment ──
  let runId: string;
  try {
    runId = await registerWithRetry(spec);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`[azure-webhook] DURABLE ENQUEUE FAILED for PR #${prId}: ${message}`);
    void sendReviewAlert(`Durable enqueue failed for ${project} PR #${prId}`, {
      provider: "AZURE_DEVOPS", error: message.slice(0, 300),
    });
    return NextResponse.json({ error: "Job registration unavailable — redeliver", detail: message.slice(0, 300) }, { status: 503 });
  }

  // Ack fast; return the review Promise so Next/Vercel waitUntil tracks it.
  const invocationStartedAt = Date.now();
  after(async () => {
    try {
      const outcome = await runReviewJob({ spec, adapter: createAzureAdapter(spec), runId, invocationStartedAt });
      console.info(`[azure-webhook] job settled runId=${runId} provider=${spec.provider} pr=${prId} status=${outcome.status}${outcome.reason ? ` reason=${outcome.reason}` : ""}`);
    } catch (error) {
      const errorName = error instanceof Error ? error.name : "UnknownError";
      console.error(`[azure-webhook] review escaped runId=${runId} provider=${spec.provider} pr=${prId} phase=runner outcome=unknown errorName=${errorName}`);
    }
  });
  return NextResponse.json({ ok: true, queued: true, runId, prId });
}
