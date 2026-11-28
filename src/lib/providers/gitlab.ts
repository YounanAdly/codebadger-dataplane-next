// src/lib/providers/gitlab.ts
/**
 * GitLab-specific provider adapter.
 * Handles all GitLab API interactions for MR reviews: fetching the MR diff
 * and posting/updating the review summary note. Mirrors providers/github.ts.
 */
import {
  SUMMARY_MARKER,
  isSummaryComment,
} from "@/lib/branding";
import { getGitLabToken } from "@/lib/control-plane";
import { renderComment } from "@/lib/providers/github";

export interface GitLabCredentials {
  token: string;
  baseUrl: string;
}

export async function getGitLabCredentials(): Promise<GitLabCredentials> {
  const creds = await getGitLabToken();
  if (!creds)
    throw new Error(
      "GitLab token unavailable (Control Plane credentials and GITLAB_TOKEN env both missing)"
    );
  return creds;
}

/** Raw GitLab REST call — exported for the review-job module's
 *  freshness/marker-reconciliation calls (same auth semantics). */
export function api(
  creds: GitLabCredentials,
  path: string,
  init?: RequestInit
): Promise<Response> {
  return fetch(`${creds.baseUrl}/api/v4${path}`, {
    ...init,
    headers: {
      Authorization: `Bearer ${creds.token}`,
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    signal: AbortSignal.timeout(20000),
  });
}

interface GitLabMrFileDiff {
  old_path?: string;
  new_path?: string;
  diff?: string;
}

/**
 * Unified diff text for an MR — same shape fetchPrDiff produces for GitHub,
 * so reviewer-core and diffStats work unchanged. GitLab returns per-file
 * patches without the "diff --git" header, so we synthesize one per file.
 */
export async function fetchMrDiff(
  creds: GitLabCredentials,
  projectId: string,
  mrIid: number
): Promise<string> {
  const encoded = encodeURIComponent(projectId);
  const parts: string[] = [];
  for (let page = 1; page <= 5; page++) {
    const res = await api(
      creds,
      `/projects/${encoded}/merge_requests/${mrIid}/diffs?per_page=100&page=${page}`
    );
    if (!res.ok) {
      throw new Error(`GitLab MR diff fetch failed: ${res.status}`);
    }
    const files = (await res.json()) as GitLabMrFileDiff[];
    for (const f of files) {
      if (!f.diff) continue;
      const oldPath = f.old_path || f.new_path || "unknown";
      const newPath = f.new_path || f.old_path || "unknown";
      parts.push(`diff --git a/${oldPath} b/${newPath}\n${f.diff}`);
    }
    if (files.length < 100) break;
  }
  return parts.join("\n");
}

/** Single MR by iid — used as a fallback for the head SHA on update events. */
export async function fetchMrHeadSha(
  creds: GitLabCredentials,
  projectId: string,
  mrIid: number
): Promise<string> {
  const res = await api(
    creds,
    `/projects/${encodeURIComponent(projectId)}/merge_requests/${mrIid}`
  );
  if (!res.ok) return "";
  const mr = (await res.json()) as { sha?: string; diff_refs?: { head_sha?: string } };
  return mr.sha || mr.diff_refs?.head_sha || "";
}

// ── Review notes on the MR ──

/**
 * Post or replace the bot summary note (replace mode, keyed on the summary
 * marker — mirrors postSummary for GitHub).
 */
export async function postMrSummary(
  creds: GitLabCredentials,
  projectId: string,
  mrIid: number,
  markdown: string
): Promise<void> {
  const body = `${SUMMARY_MARKER}\n${markdown}`;
  const encoded = encodeURIComponent(projectId);

  try {
    const list = await api(
      creds,
      `/projects/${encoded}/merge_requests/${mrIid}/notes?per_page=100&sort=desc&order_by=created_at`
    );
    if (list.ok) {
      const notes = (await list.json()) as Array<{ id: number; body: string }>;
      const mine = notes.find((n) => isSummaryComment(n.body || ""));
      if (mine) {
        const upd = await api(
          creds,
          `/projects/${encoded}/merge_requests/${mrIid}/notes/${mine.id}`,
          { method: "PUT", body: JSON.stringify({ body }) }
        );
        if (upd.ok) return;
        console.warn("[gitlab] summary note update failed — posting a new one");
      }
    }
  } catch (e: any) {
    console.warn(`[gitlab] summary lookup failed — posting a new note: ${e.message}`);
  }

  const res = await api(
    creds,
    `/projects/${encoded}/merge_requests/${mrIid}/notes`,
    { method: "POST", body: JSON.stringify({ body }) }
  );
  if (!res.ok) {
    throw new Error(`GitLab summary note post failed: ${res.status}`);
  }
}

export { renderComment };
