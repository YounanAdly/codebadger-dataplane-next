// src/lib/review-jobs/title-operation.ts
/**
 * Once-per-PR AI title generation (V6).
 *
 * The title is NOT part of the review pipeline any more: it used to be
 * generated inside `buildDiff` on every `created` run — including every
 * retry, resume and recovery of that run — and every execution spent another
 * Gemini request. Now:
 *
 *   review succeeds (finalized `success`) → `begin` creates the single
 *   per-PR title operation (unique key = idempotency) → one durable AI
 *   operation (same 6-attempt retry policy, saved response) → the generated
 *   title is persisted BEFORE the provider is touched → the provider update
 *   runs only if the user has not changed the title meanwhile → the exact
 *   outcome is recorded.
 *
 * Any failure here is isolated from the review result, which is already
 * final. An apply failure never regenerates the title.
 */
import {
  beginTitleOperation,
  recordGeneratedTitle,
  recordTitleOutcome,
  type ReviewJobProvider,
  type TitleClaim,
} from "../control-plane.ts";
import { LeaseLostError } from "../reviewer-core/review-checkpoints.ts";
import { AiDeadlineError, AiOperationDeferred, AiOperationFailed, AiPersistenceError } from "../reviewer-core/ai-errors.ts";
import { runAiOperation } from "../reviewer-core/ai-operation.ts";
import { createControlPlaneAiStore } from "../reviewer-core/ai-store.ts";

/** Provider-side capabilities the title operation needs (Azure DevOps today). */
export interface TitleProviderOps {
  fetchCurrentTitle(): Promise<string | null>;
  listChangedFiles(): Promise<string[]>;
  applyTitle(title: string): Promise<void>;
}

export type TitleRunResult = "applied" | "skipped" | "deferred" | "failed" | "not_started";

const TITLE_PATTERN = /^(feat|fix|style|i18n|test|chore|docs|ci|refactor|perf|build):\s.+/;

const TITLE_SYSTEM = "You write concise pull request titles in conventional-commit format. Output only the title.";

export function buildTitlePrompt(files: string[]): string {
  return `Based on these changed files: ${files.join(", ")}\n\nGenerate a concise PR title following conventional commits format.\n\nRules:\n- Use one of these prefixes: feat | fix | style | i18n | test | chore | docs | ci | refactor | perf | build\n- Maximum 10 words.\n- Be specific about what changed.\n- Output ONLY the title. No quotes. No markdown.`;
}

/** Throws (→ recorded as unusable output, retryable) when the model's answer
 *  is not a well-formed conventional-commit title. */
export function parseGeneratedTitle(text: string): string {
  const cleaned = text.replace(/["`\n\r]/g, "").trim().slice(0, 200);
  if (!TITLE_PATTERN.test(cleaned)) throw new Error("generated title is not a conventional-commit title");
  return cleaned;
}

interface ProcessInput {
  claim: Pick<TitleClaim, "titleOperationId" | "claimToken" | "resume" | "originalTitle" | "generatedTitle">;
  ops: TitleProviderOps;
  deadlineAt?: number;
  externalAbort?: AbortSignal;
  /** Test seam. */
  now?: () => number;
}

/** Generate (if needed) and apply the title for an already-claimed operation. */
export async function processTitleOperation(input: ProcessInput): Promise<TitleRunResult> {
  const { claim, ops } = input;
  const fence = { kind: "title" as const, titleOperationId: claim.titleOperationId, claimToken: claim.claimToken };
  let generated = claim.generatedTitle;

  try {
    if (claim.resume === "generate" || !generated) {
      const files = (await ops.listChangedFiles()).slice(0, 60);
      if (files.length === 0) {
        await recordTitleOutcome({ ...fence, outcome: "skipped_unchanged", error: "no changed files to title" });
        return "skipped";
      }
      const outcome = await runAiOperation(
        {
          store: createControlPlaneAiStore(() => fence),
          identity: null,
          deadlineAt: input.deadlineAt,
          externalAbort: input.externalAbort,
          now: input.now,
        },
        { phase: "title", batchIndex: 0, system: TITLE_SYSTEM, user: buildTitlePrompt(files), parse: parseGeneratedTitle }
      );
      generated = outcome.value;
      // Persist BEFORE touching the provider: an apply failure must never
      // trigger a second AI generation.
      const saved = await recordGeneratedTitle({ ...fence, title: generated, attemptId: outcome.attemptId });
      if (!saved) return "failed";
    }

    const current = await ops.fetchCurrentTitle();
    if (current !== null && current === generated) {
      await recordTitleOutcome({ ...fence, outcome: "skipped_unchanged" });
      return "skipped";
    }
    if (current !== null && claim.originalTitle !== null && current !== claim.originalTitle) {
      // The author changed the title after the review started — never overwrite.
      await recordTitleOutcome({ ...fence, outcome: "skipped_user_modified" });
      return "skipped";
    }
    try {
      await ops.applyTitle(generated as string);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      await recordTitleOutcome({ ...fence, outcome: "apply_failed", error: message.slice(0, 300), retryable: true });
      return "failed";
    }
    await recordTitleOutcome({ ...fence, outcome: "applied" });
    return "applied";
  } catch (error) {
    // CP already scheduled any AI retry (title op → retry_wait) or recorded
    // the final failure; the claim queue resumes it. Never throw into the
    // already-final review.
    if (error instanceof AiOperationDeferred || error instanceof AiDeadlineError) return "deferred";
    if (error instanceof AiOperationFailed || error instanceof LeaseLostError || error instanceof AiPersistenceError) {
      console.warn(`[title] operation ${claim.titleOperationId} stopped: ${error.message.slice(0, 200)}`);
      return "failed";
    }
    console.warn(`[title] operation ${claim.titleOperationId} error: ${error instanceof Error ? error.message.slice(0, 200) : "unknown"}`);
    return "failed";
  }
}

/** After a run was finalized `success`: start (at most once per PR) the title
 *  operation and process it when this invocation owns the claim. */
export async function runTitleAfterSuccess(input: {
  provider: ReviewJobProvider;
  repositoryId: string;
  prNumber: number;
  runId: string;
  ops: TitleProviderOps;
  deadlineAt?: number;
  externalAbort?: AbortSignal;
}): Promise<TitleRunResult> {
  try {
    const currentTitle = await input.ops.fetchCurrentTitle().catch(() => null);
    const begin = await beginTitleOperation({
      runId: input.runId,
      provider: input.provider,
      repositoryId: input.repositoryId,
      prNumber: input.prNumber,
      currentTitle,
    });
    if (!begin.proceed) return "not_started";
    return await processTitleOperation({
      claim: {
        titleOperationId: begin.titleOperationId,
        claimToken: begin.claimToken,
        resume: begin.resume,
        originalTitle: begin.originalTitle,
        generatedTitle: begin.generatedTitle,
      },
      ops: input.ops,
      deadlineAt: input.deadlineAt,
      externalAbort: input.externalAbort,
    });
  } catch (error) {
    console.warn(`[title] could not start title operation: ${error instanceof Error ? error.message.slice(0, 200) : "unknown"}`);
    return "failed";
  }
}
