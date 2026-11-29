// src/lib/reviewer-core/review-checkpoints.ts
/**
 * Canonical review identity, checkpoint typing, and resume merging.
 *
 * Identity rules (V5.1):
 * - configHash    = sha256(rules text | prompt version | batching version |
 *                   model | temperature) — checkpoints never cross configs.
 * - revisionFingerprint = sha256(provider|repositoryId|prNumber|diffSha256)
 *   where the diff is the exact text submitted to the AI (post-truncation) —
 *   a target-branch change with the same head produces a different diff and
 *   therefore a different fingerprint (checkpoints invalid, review restarts).
 * - Integration results live in a separate `checkpointType: "integration"`
 *   slot so batch numbering (0- or 1-based) can never collide with them.
 */
import { createHash } from "node:crypto";
import type { ReviewFileGroup } from "./review-batching.ts";

export const PROMPT_VERSION = "v5.1";
export const BATCHING_VERSION = "v5.1";

export type ReviewEvent = {
  event: string;
  /** Stable per-run idempotency key — duplicate submissions are dropped. */
  idempotencyKey?: string | null;
  stage?: string | null;
  state?: string | null;
  attemptId?: string | null;
  phase?: string | null;
  batchIndex?: number | null;
  batchCount?: number | null;
  provider?: string | null;
  model?: string | null;
  attempt?: number | null;
  httpStatus?: number | null;
  finishReason?: string | null;
  promptTokens?: number | null;
  outputTokens?: number | null;
  thoughtsTokens?: number | null;
  totalTokens?: number | null;
  durationMs?: number | null;
  detail?: string | null;
  /** Findings count for completed batches (safe aggregate only). */
  findings?: number | null;
};

export interface SavedPlan {
  groups: ReviewFileGroup[];
  batchFileIds: number[][];
  batchCount: number;
  source: "ai" | "deterministic";
}

export interface SavedBatch {
  checkpointType: "batch" | "integration";
  batchIndex: number;
  batchCount: number;
  payload: {
    summary?: string;
    verdict?: string;
    prTitle?: string;
    /** Normalized findings — explanation/suggestion included (needed to
     *  publish after resume). Stored encrypted at rest on the control plane. */
    findings?: any[];
  };
  provider?: string | null;
  model?: string | null;
  usage?: Record<string, unknown> | null;
}

export interface ResumeState {
  plan?: SavedPlan | null;
  batches: SavedBatch[];
}

export interface ReviewRunHooks {
  /** Telemetry — best-effort; failures never break the review. */
  onEvent?: (event: ReviewEvent) => void;
  /**
   * CRITICAL event persistence (V5.2) — awaited; MUST throw on persistence
   * failure after bounded retries. Stage advancement gates on it: a lost
   * critical event stops the run (interrupted) rather than faking progress.
   * No-op when the run has no durable row (e.g. local reviews).
   */
  criticalEvent?: (event: ReviewEvent, idempotencyKey: string) => Promise<void>;
  /** Prior AI attempt outcome for (batch, phase): 'unknown' means a previous
   *  run sent the request but never durably recorded a result — a replacement
   *  request requires explicit user confirmation (V5.2 §3). */
  attemptOutcome?: (batchIndex: number, phase: "review" | "integration") => "unknown" | "confirmed" | "completed" | "failed" | "rejected" | "none";
  /** Persist the AI request lifecycle before send and on known failures. */
  recordAiAttemptOutcome?: (
    batchIndex: number,
    phase: "review" | "integration",
    outcome: "unknown" | "failed" | "rejected",
    errorClass?: string
  ) => Promise<void>;
  /** Caller-computed revision fingerprint (from the SAME submitted diff) —
   *  combined with the engine's configHash forms the checkpoint identity. */
  identity?: { revisionFingerprint: string };
  savePlan?: (plan: SavedPlan, identity: CheckpointIdentity) => Promise<void> | void;
  /** Called the moment a batch/integration result succeeds (write-as-you-go). */
  saveBatch?: (batch: SavedBatch, identity: CheckpointIdentity) => Promise<void> | void;
  /** Load plan + completed batches for this exact identity, or null. */
  loadResumeState?: (identity: CheckpointIdentity) => Promise<ResumeState | null> | ResumeState | null;
  /** Soft time budget for the whole run — exceeding it throws InterruptedError
   *  BEFORE the next batch instead of running into the hard function kill. */
  timeBudgetMs?: number;
  /** Lease-loss abort signal — merged into provider calls and publish calls. */
  externalAbort?: AbortSignal;
  /** Persist JSON contract rejections before the batch is marked failed. */
  onJsonRejected?: (batchIndex: number, phase: "review" | "integration", errorClass: string) => Promise<void> | void;
  /** Prior JSON rejection attempts for this identity (from the CP ledger). */
  jsonAttempts?: (batchIndex: number, phase: "review" | "integration") => number;
}

/** Stable idempotency keys for critical lifecycle events. */
export function eventKey(...parts: Array<string | number>): string {
  return parts.join(":");
}

export interface CheckpointIdentity {
  revisionFingerprint: string;
  configHash: string;
}

/** Soft stop — progress is checkpointed, the run stays resumable. */
export class InterruptedError extends Error {
  readonly phase: string;
  readonly batchIndex?: number;
  constructor(message: string, phase: string, batchIndex?: number) {
    super(message);
    this.name = "InterruptedError";
    this.phase = phase;
    this.batchIndex = batchIndex;
  }
}

/** Lease ownership lost — every further write/publish must abort. */
export class LeaseLostError extends Error {
  readonly reason: string;
  constructor(reason: string) {
    super(`Lease ownership lost: ${reason}`);
    this.name = "LeaseLostError";
    this.reason = reason;
  }
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

export function computeConfigHash(input: {
  rulesText: string;
  model: string;
  temperature?: number;
}): string {
  return sha256(
    [input.rulesText, PROMPT_VERSION, BATCHING_VERSION, input.model, input.temperature ?? 0.1].join("\0")
  );
}

/** The diff must be the EXACT text submitted to the AI (after truncation). */
export function computeRevisionFingerprint(input: {
  provider: string;
  repositoryId: string;
  prNumber: number;
  diff: string;
}): string {
  return sha256([input.provider, input.repositoryId, input.prNumber, input.diff].join("\0"));
}

/** Hidden marker identifying the published review content+config pair. */
export function buildReviewMarker(identity: CheckpointIdentity & {
  provider: string;
  repositoryId: string;
  prNumber: number;
}): string {
  const hash = sha256(
    [identity.provider, identity.repositoryId, identity.prNumber, identity.revisionFingerprint, identity.configHash].join("|")
  );
  return `codrevia-review:${hash.slice(0, 32)}`;
}

/**
 * Split saved checkpoint rows into restored results keyed by batch index and
 * the batch indexes that still need execution. Integration rows are excluded
 * (the caller handles the integration slot separately).
 */
export function mergeResumeState(
  batchCount: number,
  savedBatches: SavedBatch[]
): { restored: Map<number, SavedBatch>; remaining: number[] } {
  const restored = new Map<number, SavedBatch>();
  for (const saved of savedBatches) {
    if (saved.checkpointType !== "batch") continue;
    if (!Number.isInteger(saved.batchIndex) || saved.batchIndex < 1 || saved.batchIndex > batchCount) continue;
    if (!saved.payload || !Array.isArray(saved.payload.findings)) continue;
    if (!saved.payload.verdict || typeof saved.payload.summary !== "string") continue;
    restored.set(saved.batchIndex, saved);
  }
  const remaining: number[] = [];
  for (let index = 1; index <= batchCount; index++) {
    if (!restored.has(index)) remaining.push(index);
  }
  return { restored, remaining };
}

export function findIntegrationCheckpoint(savedBatches: SavedBatch[]): SavedBatch | null {
  const integration = savedBatches.find((saved) => saved.checkpointType === "integration");
  if (!integration) return null;
  if (!integration.payload || !Array.isArray(integration.payload.findings)) return null;
  if (!integration.payload.verdict || typeof integration.payload.summary !== "string") return null;
  return integration;
}

/** Test hook: force an interruption after N completed batches (V5.1 §6). */
export function forceInterruptAfterBatch(): number | null {
  const configured = Number(process.env.REVIEW_FORCE_INTERRUPT_AFTER_BATCH);
  return Number.isInteger(configured) && configured > 0 ? configured : null;
}
