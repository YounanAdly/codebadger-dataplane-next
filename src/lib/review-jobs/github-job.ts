// src/lib/review-jobs/github-job.ts
/**
 * GitHub adapter for the durable review-job lifecycle: freshness refs,
 * diff build, marker-guarded idempotent publish, and marker reconciliation.
 */
import type { Octokit } from "@octokit/rest";
import { makeOctokit, fetchPrDiff, renderComment, postSummary, cleanupOldBotComments, postReview } from "../providers/github.ts";
import { executeReview } from "../reviewer-core/ai-review.ts";
import type { ProviderReviewAdapter, ReviewJobSpec } from "./runner.ts";

const MARKER_HTML = (marker: string) => `<!-- ${marker} -->`;

export function createGithubAdapter(spec: ReviewJobSpec): ProviderReviewAdapter & { octokit: Promise<Octokit> } {
  const owner = String(spec.jobPayload?.owner ?? "");
  const repo = String(spec.jobPayload?.repo ?? "");
  if (!owner || !repo) throw new Error("github adapter requires owner/repo in jobPayload");

  const octokitPromise = makeOctokit();
  const prNumber = spec.prNumber;
  const metadata = {
    title: String(spec.jobPayload?.title ?? `PR #${prNumber}`),
    user: String(spec.jobPayload?.authorDisplayName ?? "unknown"),
    body: (spec.jobPayload?.description as string | undefined) ?? null,
  };

  return {
    octokit: octokitPromise,

    async fetchCurrentRefs() {
      try {
        const octokit = await octokitPromise;
        const { data: pr } = await octokit.rest.pulls.get({ owner, repo, pull_number: prNumber });
        return { headSha: pr.head.sha, baseSha: pr.base?.sha ?? undefined };
      } catch (error) {
        console.warn(`[github-job] PR fetch failed:`, error instanceof Error ? error.message : error);
        return null;
      }
    },

    async buildDiff() {
      const octokit = await octokitPromise;
      const diff = await fetchPrDiff(octokit, owner, repo, prNumber);
      const limited = diff.length > 50_000 ? diff.slice(0, 50_000) + "\n\n[...truncated...]" : diff;
      return { diff: limited };
    },

    async fetchPrMetadata() {
      return { title: metadata.title, user: metadata.user, body: metadata.body };
    },

    /** Publish with the canonical marker: summary (replace-mode) + inline
     *  review SKIPPED when the same content+config marker already exists. */
    async publishToProvider({ result, marker }) {
      const octokit = await octokitPromise;
      const summaryWithMarker = `${result.summaryMd}\n${MARKER_HTML(marker)}`;

      // Publish-once guard: a bot review carrying THIS marker means the exact
      // content+config already landed — never duplicate. A DIFFERENT marker
      // (config/rules changed on the same commit) publishes a new review.
      const existing = await findMarkerReview(octokit, owner, repo, prNumber, marker);
      if (existing.found) {
        await postSummary(octokit, owner, repo, prNumber, summaryWithMarker);
        return { source: "github", skippedExisting: true, reviewId: existing.reviewId, marker };
      }

      try { await cleanupOldBotComments(octokit, owner, repo, prNumber); } catch { /* best-effort */ }
      await postSummary(octokit, owner, repo, prNumber, summaryWithMarker);

      let reviewId: number | undefined;
      try {
        const { data: review } = await octokit.rest.pulls.createReview({
          owner, repo, pull_number: prNumber,
          commit_id: spec.headSha,
          event: "COMMENT",
          ...(result.comments.length > 0
            ? { comments: result.comments.map((c) => ({ path: c.file, body: c.body, side: "RIGHT" as const, ...(c.endLine && c.endLine > c.line ? { start_line: c.line, start_side: "RIGHT" as const, line: c.endLine } : {}) })) }
            : { body: "Codrevia: no inline findings." }),
        });
        reviewId = review?.id;
      } catch (error) {
        console.warn(`[github-job] inline review failed:`, error instanceof Error ? error.message : error);
      }
      return { source: "github", reviewId, marker };
    },

    /** Full-pagination search over submitted reviews for the marker. */
    async findPublishedMarker(marker) {
      try {
        const octokit = await octokitPromise;
        const found = await findMarkerReview(octokit, owner, repo, prNumber, marker);
        return found.found ? { found: true, ref: { source: "github_review", reviewId: found.reviewId, marker } } : { found: false };
      } catch (error) {
        console.warn(`[github-job] marker search failed:`, error instanceof Error ? error.message : error);
        throw error; // reconciliation treats provider blips as unproven
      }
    },

    renderComment,
  };
}

/** Paginated search for a bot review whose body carries the marker. */
async function findMarkerReview(
  octokit: Octokit,
  owner: string,
  repo: string,
  prNumber: number,
  marker: string
): Promise<{ found: boolean; reviewId?: number }> {
  const needle = MARKER_HTML(marker);
  for (let page = 1; page <= 10; page++) {
    const { data: reviews } = await octokit.rest.pulls.listReviews({
      owner, repo, pull_number: prNumber, per_page: 100, page,
    });
    for (const review of reviews) {
      if (review.body?.includes(needle)) return { found: true, reviewId: review.id };
    }
    if (reviews.length < 100) break;
  }
  return { found: false };
}

export { executeReview };
