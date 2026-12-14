// src/lib/review-jobs/gitlab-job.ts
/**
 * GitLab adapter — freshness over the full diff_refs triple
 * (head_sha + base_sha + start_sha), MR diff build, sticky summary publish
 * with the canonical marker, and paginated marker reconciliation.
 */
import { getGitLabCredentials, fetchMrDiff, postMrSummary, api } from "../providers/gitlab.ts";
import { renderComment } from "../providers/github.ts";
import type { ProviderReviewAdapter, ReviewJobSpec } from "./runner.ts";

const MARKER_HTML = (marker: string) => `<!-- ${marker} -->`;

export function createGitLabAdapter(spec: ReviewJobSpec): ProviderReviewAdapter {
  const projectId = spec.repositoryId;
  const mrIid = spec.prNumber;
  const encoded = encodeURIComponent(projectId);
  const credsPromise = getGitLabCredentials();
  const metadata = {
    title: String(spec.jobPayload?.title ?? `MR !${mrIid}`),
    user: String(spec.jobPayload?.authorDisplayName ?? "unknown"),
    body: (spec.jobPayload?.description as string | undefined) ?? null,
  };

  return {
    /** diff_refs triple — any change means the diff content changed. */
    async fetchCurrentRefs() {
      try {
        const creds = await credsPromise;
        const res = await api(creds, `/projects/${encoded}/merge_requests/${mrIid}`);
        if (!res.ok) return null;
        const mr = (await res.json()) as {
          sha?: string;
          diff_refs?: { head_sha?: string; base_sha?: string; start_sha?: string };
        };
        const head = mr.diff_refs?.head_sha || mr.sha;
        if (!head) return null;
        return { headSha: head, baseSha: mr.diff_refs?.base_sha, startSha: mr.diff_refs?.start_sha };
      } catch (error) {
        console.warn(`[gitlab-job] MR fetch failed:`, error instanceof Error ? error.message : error);
        return null;
      }
    },

    async buildDiff() {
      const creds = await credsPromise;
      const diff = await fetchMrDiff(creds, projectId, mrIid);
      const limited = diff.length > 50_000 ? diff.slice(0, 50_000) + "\n\n[...truncated...]" : diff;
      return { diff: limited, partial: limited !== diff };
    },

    async fetchPrMetadata() {
      return { title: metadata.title, user: metadata.user, body: metadata.body };
    },

    /** Sticky note (replace-mode) with the marker — republish never duplicates. */
    async publishToProvider({ result, marker }) {
      const creds = await credsPromise;
      await postMrSummary(creds, projectId, mrIid, `${result.summaryMd}\n${MARKER_HTML(marker)}`);
      return { source: "gitlab_note", marker };
    },

    /** Paginated notes search for the marker. */
    async findPublishedMarker(marker) {
      const creds = await credsPromise;
      const needle = MARKER_HTML(marker);
      for (let page = 1; page <= 10; page++) {
        const res = await api(creds, `/projects/${encoded}/merge_requests/${mrIid}/notes?per_page=100&page=${page}&sort=desc&order_by=created_at`);
        if (!res.ok) throw new Error(`notes search failed: ${res.status}`);
        const notes = (await res.json()) as Array<{ id: number; body: string }>;
        for (const note of notes) {
          if (note.body?.includes(needle)) return { found: true, ref: { source: "gitlab_note", noteId: note.id, marker } };
        }
        if (notes.length < 100) break;
      }
      return { found: false };
    },

    renderComment,
  };
}
