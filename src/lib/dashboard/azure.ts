// src/lib/dashboard/azure.ts
//
// Azure DevOps data provider for the dashboard — the ADO counterpart of the
// GitHub octokit calls the dashboard pages make. All calls use the same
// fresh Entra Bearer token (legacy PAT fallback) the review runner uses,
// resolved through the Control Plane credentials endpoint.

import { getAzureDevOpsToken } from "../control-plane.ts";
import { isSummaryComment, reviewMetrics } from "../branding.ts";
import { dashboardReview, type DashboardReview, type InlineNote } from "./review.ts";

const API_VERSION = "7.1-preview.1";

export interface AzureDashboardContext {
  authHeader: string;
  org: string;
  project: string;
  repoName: string;
}

/** Resolve the ADO context for this deployment, or null when not Azure-configured. */
export async function getAzureDashboardContext(): Promise<AzureDashboardContext | null> {
  const creds = await getAzureDevOpsToken();
  if (!creds) return null;
  const project =
    creds.project ||
    process.env.SYSTEM_TEAMPROJECT ||
    "";
  const repoName =
    creds.repositoryName ||
    process.env.BUILD_REPOSITORY_NAME ||
    "";
  if (!project || !repoName) return null;
  return {
    authHeader: creds.authHeader,
    org: creds.organization,
    project,
    repoName,
  };
}

async function ado<T = any>(
  ctx: AzureDashboardContext,
  path: string,
  init: any = {}
): Promise<T> {
  const sep = path.includes("?") ? "&" : "?";
  const url = `https://dev.azure.com/${encodeURIComponent(ctx.org)}/${encodeURIComponent(
    ctx.project
  )}/_apis/git/repositories/${encodeURIComponent(ctx.repoName)}${path}${sep}api-version=${API_VERSION}`;
  const res = await fetch(url, {
    ...init,
    headers: {
      accept: "application/json",
      authorization: ctx.authHeader,
      "user-agent": "Codrevia-Dataplane-Dashboard",
      ...(init.body ? { "content-type": "application/json" } : {}),
      ...(init.headers || {}),
    },
  });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(`Azure ${init.method || "GET"} ${path} → ${res.status}: ${err.slice(0, 300)}`);
  }
  if (res.status === 204) return null as T;
  return res.json();
}

export interface AzurePrRow {
  id: number;
  title: string;
  author: string;
  avatar: string;
  sourceBranch: string;
  targetBranch: string;
  state: string; // active | completed | abandoned
  updatedAt: string;
  createdByBot: boolean;
  verdict: string; // success | failure | comment | pending
  findings: number | null;
  /** Per-severity totals parsed from the bot summary badge. */
  severityCounts: Record<string, number>;
  reviewDate: string;
}

/** Recent PRs with Codrevia review verdicts (threads summary comment). */
export async function listAzurePullRequests(
  ctx: AzureDashboardContext,
  limit = 25
): Promise<AzurePrRow[]> {
  const data = await ado(ctx, `/pullrequests?searchCriteria.status=all&$top=${limit}`);
  const prs: any[] = data.value || [];

  const rows: AzurePrRow[] = [];
  for (const pr of prs) {
    let verdict = "pending";
    let count: number | null = null;
    let reviewDate = "";
    let createdByBot = false;
    let severityCounts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    try {
      const threads = await ado(ctx, `/pullrequests/${pr.pullRequestId}/threads`);
      for (const t of threads.value || []) {
        const first = (t.comments || [])[0];
        if (!first) continue;
        const text = first.content || "";
        if (isSummaryComment(text)) {
          createdByBot = true;
          ({ verdict, findings: count, severityCounts } = reviewMetrics(text));
          reviewDate = first.publishedDate || "";
          break;
        }
      }
    } catch {
      /* threads are cosmetic — skip on failure */
    }
    rows.push({
      id: pr.pullRequestId,
      title: pr.title || "",
      author: pr.createdBy?.displayName || pr.createdBy?.uniqueName || "unknown",
      avatar: "",
      sourceBranch: (pr.sourceRefName || "").replace("refs/heads/", ""),
      targetBranch: (pr.targetRefName || "").replace("refs/heads/", ""),
      state: pr.status || "unknown",
      updatedAt: pr.closedDate || pr.creationDate || "",
      createdByBot,
      verdict,
      findings: count,
      severityCounts,
      reviewDate,
    });
  }
  return rows;
}

export interface AzurePrDetail {
  id: number;
  title: string;
  author: string;
  sourceBranch: string;
  targetBranch: string;
  state: string;
  creationDate: string;
  webUrl: string;
  review: DashboardReview;
}

interface AzureThread {
  id: number;
  isDeleted?: boolean;
  comments?: Array<{ id: number; content?: string; isDeleted?: boolean }>;
  threadContext?: {
    filePath?: string;
    rightFileStart?: { line: number };
    rightFileEnd?: { line: number };
    leftFileStart?: { line: number };
    leftFileEnd?: { line: number };
  };
}

/** One PR + its Codrevia summary comment and inline findings. */
export async function getAzurePullRequestDetail(
  ctx: AzureDashboardContext,
  prId: number
): Promise<AzurePrDetail | null> {
  let pr: any;
  try {
    pr = await ado(ctx, `/pullrequests/${prId}`);
  } catch {
    return null;
  }
  const webUrl = `https://dev.azure.com/${encodeURIComponent(ctx.org)}/${encodeURIComponent(
    ctx.project
  )}/_git/${encodeURIComponent(ctx.repoName)}/pullrequest/${prId}`;

  let summaryBody: string | null = null;
  const notes: InlineNote[] = [];
  const warnings: string[] = [];
  try {
    const threads = await ado<{ value: AzureThread[] }>(ctx, `/pullrequests/${prId}/threads`);
    if (!Array.isArray(threads?.value)) throw new Error("Invalid Azure DevOps threads response");
    for (const t of threads.value) {
      if (t.isDeleted) continue;
      for (const c of t.comments || []) {
        if (c.isDeleted) continue;
        const body = c.content || "";
        if (isSummaryComment(body) && !summaryBody) {
          summaryBody = body;
          continue;
        }
        const position = t.threadContext;
        const left = !position?.rightFileStart && !!position?.leftFileStart;
        notes.push({
          key: `ADO-${t.id}-${c.id}`, body, left,
          path: (position?.filePath || "").replace(/^\//, ""),
          line: position?.rightFileStart?.line ?? position?.leftFileStart?.line,
          endLine: left ? position?.leftFileEnd?.line : position?.rightFileEnd?.line,
          href: `${webUrl}?discussionId=${t.id}`,
        });
      }
    }
  } catch {
    warnings.push("Azure DevOps threads could not be fully loaded. The report may be incomplete.");
  }

  return {
    id: pr.pullRequestId,
    title: pr.title || "",
    author: pr.createdBy?.displayName || pr.createdBy?.uniqueName || "unknown",
    sourceBranch: (pr.sourceRefName || "").replace("refs/heads/", ""),
    targetBranch: (pr.targetRefName || "").replace("refs/heads/", ""),
    state: pr.status || "unknown",
    creationDate: pr.creationDate || "",
    webUrl,
    review: dashboardReview(summaryBody, notes, warnings),
  };
}

export interface AzureBranchRow {
  name: string;
  aheadCount?: number;
  isDefault: boolean;
}

/** Branches of the repository (stats include ahead counts; default from repo). */
export async function listAzureBranches(
  ctx: AzureDashboardContext
): Promise<AzureBranchRow[]> {
  const repo = await ado(ctx, "");
  const defaultBranch = (repo.defaultBranch || "refs/heads/main").replace("refs/heads/", "");
  const data = await ado(ctx, `/stats/branches`);
  return (data.value || [])
    .map((b: any) => ({
      name: (b.name || "").replace("refs/heads/", ""),
      aheadCount: b.aheadCount,
      isDefault: (b.name || "").replace("refs/heads/", "") === defaultBranch,
    }))
    .filter((b: AzureBranchRow) => !!b.name)
    .sort((a: AzureBranchRow, b: AzureBranchRow) => a.name.localeCompare(b.name));
}

export interface AzureCommitRow {
  sha: string;
  message: string;
  author: string;
  date: string;
}

/** Recent commits on one branch (default when omitted). */
export async function listAzureCommits(
  ctx: AzureDashboardContext,
  branch?: string
): Promise<AzureCommitRow[]> {
  const q = branch ? `&searchCriteria.itemVersion.version=${encodeURIComponent(branch)}` : "";
  const data = await ado(ctx, `/commits?searchCriteria.itemVersion.versionType=branch&$top=30${q}`);
  return (data.value || []).map((c: any) => ({
    sha: c.commitId || "",
    message: (c.comment || "").split("\n")[0],
    author: c.author?.name || c.committer?.name || "unknown",
    date: c.author?.date || c.committer?.date || "",
  }));
}
