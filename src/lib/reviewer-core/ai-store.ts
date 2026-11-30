// src/lib/reviewer-core/ai-store.ts
/**
 * Durable AI-attempt store — the Data Plane's client for the Control Plane's
 * attempt ledger (`/api/ingest/review-ai/*`).
 *
 * Every provider request is bracketed by the store:
 *   begin     → CP counts the attempt and decides send / continue / reuse the
 *               saved response / wait (retry scheduled) / fail (final)
 *   chunks    → coalesced, encrypted partial response while streaming
 *   complete  → the COMPLETE response is saved BEFORE it is parsed
 *   fail      → classified failure; CP schedules the next attempt or ends the
 *               operation (permanent / budget exhausted)
 *
 * The in-memory ephemeral store is for runs without a durable record (local
 * reviews, tests): exactly one attempt, no retries, no persistence.
 */
import { cpPostJson } from "../control-plane.ts";
import { LeaseLostError } from "./review-checkpoints.ts";
import { AiPersistenceError, type AiFailureInfo } from "./ai-errors.ts";

export type AiFenceRef =
  | { kind: "run"; runId: string; leaseToken: string; leaseEpoch: number }
  | { kind: "title"; titleOperationId: string; claimToken: string };

export interface AiOperationIdentityRef {
  repositoryId: string;
  prNumber: number;
  revisionFingerprint: string;
  configHash: string;
  batchIndex: number;
  phase: "planning" | "review" | "integration";
}

export interface AiUsage {
  reported: boolean;
  promptTokens?: number | null;
  outputTokens?: number | null;
  thoughtsTokens?: number | null;
  totalTokens?: number | null;
}

export interface AiAttemptRef {
  id: string;
  /** 1-based ordinal inside the current retry cycle (1..6). */
  cycleOrdinal: number;
}

export interface AiOperationRef {
  state: string;
  cycleAttempts: number;
  maxAttempts: number;
  nextRetryAt: string | null;
}

export type BeginDecision =
  | { action: "send"; attempt: AiAttemptRef; operation: AiOperationRef }
  | { action: "continue"; attempt: AiAttemptRef; operation: AiOperationRef; partial: { text: string; source: string; chunkCount: number; sourceAttemptId: string } }
  | {
      action: "use_saved_response";
      attempt: AiAttemptRef;
      operation: AiOperationRef;
      response: {
        text: string;
        finishReason: string | null;
        usage: AiUsage;
        httpStatus: number | null;
        durationMs: number | null;
        continuationOf: { text: string; sourceAttemptId: string } | null;
      };
    }
  | { action: "wait"; operation: AiOperationRef; nextRetryAt: string }
  | { action: "fail"; operation: AiOperationRef | null; reason: "budget_exhausted" | "permanent_failure" | "project_inactive"; errorClass: string | null; detail: string | null };

export interface BeginInput {
  identity: AiOperationIdentityRef | null;
  provider: string;
  model: string;
  clientKey: string;
  allowContinuation: boolean;
}

export interface ChunkInput {
  seq: number;
  content: string;
  isFinal?: boolean;
  finishReason?: string | null;
}

export interface CompleteInput {
  attemptId: string;
  text?: string;
  assemble?: { chunkCount: number; totalBytes: number };
  finishReason: string | null;
  httpStatus: number | null;
  durationMs: number;
  usage: AiUsage;
}

export interface FailInput {
  attemptId: string;
  failure: AiFailureInfo & { durationMs?: number; usage?: AiUsage | null };
}

export interface FailDecision {
  finalFailure: boolean;
  reason: "permanent_failure" | "budget_exhausted" | null;
  nextRetryAt: string | null;
}

export interface AiAttemptStore {
  begin(input: BeginInput): Promise<BeginDecision>;
  chunks(attemptId: string, chunks: ChunkInput[]): Promise<{ persistedThroughSeq: number; chunkCount: number; responseBytes: number }>;
  complete(input: CompleteInput): Promise<{ ok: true } | { ok: false; reason: "chunk_mismatch" | "response_too_large" }>;
  fail(input: FailInput): Promise<FailDecision>;
  /** True when attempts/responses are durably recorded (CP-backed). */
  readonly durable: boolean;
}

// ── Control Plane client ────────────────────────────────────────────────────

const TRANSIENT_RETRY_DELAYS_MS = [400, 1200];

function fenceBody(fence: AiFenceRef): Record<string, unknown> {
  return fence.kind === "run"
    ? { runId: fence.runId, leaseToken: fence.leaseToken, leaseEpoch: fence.leaseEpoch }
    : { titleOperationId: fence.titleOperationId, claimToken: fence.claimToken };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * POST with a SHORT bounded retry for transport errors and 5xx. These retries
 * only protect the bookkeeping calls (all idempotent — begin via clientKey,
 * chunks per seq, complete/fail replay) and never re-send a provider request.
 */
async function postIdempotent(step: string, path: string, body: unknown, timeoutMs: number): Promise<{ status: number; data: any }> {
  let lastStatus: number | undefined;
  let lastMessage = "";
  for (let attempt = 0; attempt <= TRANSIENT_RETRY_DELAYS_MS.length; attempt++) {
    try {
      const result = await cpPostJson(path, body, timeoutMs);
      if (result.status < 500 && result.status !== 429) return result;
      lastStatus = result.status;
    } catch (error) {
      if ((error as { code?: string })?.code === "cp_not_configured") {
        throw new AiPersistenceError(step, undefined, "control plane is not configured — durable AI attempts unavailable");
      }
      lastMessage = error instanceof Error ? error.name : "error";
    }
    if (attempt < TRANSIENT_RETRY_DELAYS_MS.length) await sleep(TRANSIENT_RETRY_DELAYS_MS[attempt]);
  }
  throw new AiPersistenceError(step, lastStatus, `control plane unreachable during ${step}${lastStatus ? ` (HTTP ${lastStatus})` : lastMessage ? ` (${lastMessage})` : ""}`);
}

function expectStaleOrThrow(step: string, status: number, data: any): never {
  if (status === 409 && (data?.reason === "stale_ownership" || data?.action === "stale_ownership")) {
    throw new LeaseLostError(`ai_${step}_stale_ownership`);
  }
  if (status === 404 && !data) {
    throw new AiPersistenceError(step, status, "control plane does not support durable AI attempts — upgrade the control plane first");
  }
  throw new AiPersistenceError(step, status, `control plane rejected AI ${step}${data?.reason ? ` (${String(data.reason).slice(0, 60)})` : ""}`);
}

export function createControlPlaneAiStore(getFence: () => AiFenceRef | null): AiAttemptStore {
  const requireFence = (step: string): AiFenceRef => {
    const fence = getFence();
    if (!fence) throw new AiPersistenceError(step, undefined, "no run lease or title claim is active");
    return fence;
  };
  return {
    durable: true,

    async begin(input) {
      const fence = requireFence("begin");
      const { status, data } = await postIdempotent("begin", "/api/ingest/review-ai/begin", {
        ...fenceBody(fence),
        ...(input.identity ? { identity: input.identity } : {}),
        provider: input.provider,
        model: input.model,
        clientKey: input.clientKey,
        allowContinuation: input.allowContinuation,
      }, 15_000);
      if (status === 403 && data?.error === "project_inactive") {
        return { action: "fail", operation: null, reason: "project_inactive", errorClass: "project_inactive", detail: "project is inactive" };
      }
      if (status !== 200 || !data || typeof data.action !== "string") return expectStaleOrThrow("begin", status, data);
      if (data.action === "stale_ownership") throw new LeaseLostError("ai_begin_stale_ownership");
      return data as BeginDecision;
    },

    async chunks(attemptId, chunks) {
      const fence = requireFence("chunks");
      const { status, data } = await postIdempotent("chunks", "/api/ingest/review-ai/chunks", {
        ...fenceBody(fence),
        attemptId,
        chunks,
      }, 15_000);
      if (status !== 200 || data?.saved !== true) return expectStaleOrThrow("chunks", status, data);
      return {
        persistedThroughSeq: Number(data.persistedThroughSeq) || 0,
        chunkCount: Number(data.chunkCount) || 0,
        responseBytes: Number(data.responseBytes) || 0,
      };
    },

    async complete(input) {
      const fence = requireFence("complete");
      const { status, data } = await postIdempotent("complete", "/api/ingest/review-ai/complete", {
        ...fenceBody(fence),
        attemptId: input.attemptId,
        ...(input.text !== undefined ? { text: input.text } : { assemble: input.assemble }),
        finishReason: input.finishReason,
        httpStatus: input.httpStatus,
        durationMs: Math.max(0, Math.round(input.durationMs)),
        usage: input.usage,
      }, 30_000);
      if (status === 200 && data?.saved === true) return { ok: true };
      if (status === 409 && data?.reason === "chunk_mismatch") return { ok: false, reason: "chunk_mismatch" };
      if (status === 413) return { ok: false, reason: "response_too_large" };
      return expectStaleOrThrow("complete", status, data);
    },

    async fail(input) {
      const fence = requireFence("fail");
      const failure = input.failure;
      const { status, data } = await postIdempotent("fail", "/api/ingest/review-ai/fail", {
        ...fenceBody(fence),
        attemptId: input.attemptId,
        failure: {
          errorClass: failure.errorClass.slice(0, 100),
          retryable: failure.retryable,
          outcome: failure.outcome,
          httpStatus: failure.httpStatus ?? null,
          retryAfterMs: failure.retryAfterMs !== undefined ? Math.min(Math.round(failure.retryAfterMs), 24 * 3_600_000) : null,
          durationMs: failure.durationMs !== undefined ? Math.max(0, Math.round(failure.durationMs)) : null,
          detail: failure.detail ? failure.detail.slice(0, 500) : null,
          finishReason: failure.finishReason ?? null,
          usage: failure.usage ?? null,
        },
      }, 15_000);
      if (status !== 200 || data?.recorded !== true) return expectStaleOrThrow("fail", status, data);
      return {
        finalFailure: data.finalFailure === true,
        reason: data.reason ?? null,
        nextRetryAt: typeof data.nextRetryAt === "string" ? data.nextRetryAt : null,
      };
    },
  };
}

// ── Ephemeral store (no durable run: local reviews, tests) ──────────────────

/**
 * Single-attempt store: `begin` always sends, `fail` is always final. There is
 * no persistence and no retry — a transient failure is returned to the caller
 * (the local-review route reports it to the CLI, which may simply run again).
 */
export function createEphemeralAiStore(): AiAttemptStore {
  let counter = 0;
  const operation = (): AiOperationRef => ({ state: "in_flight", cycleAttempts: 1, maxAttempts: 1, nextRetryAt: null });
  return {
    durable: false,
    async begin() {
      counter++;
      return { action: "send", attempt: { id: `ephemeral-${counter}`, cycleOrdinal: 1 }, operation: operation() };
    },
    async chunks(_attemptId, chunks) {
      return { persistedThroughSeq: chunks.at(-1)?.seq ?? 0, chunkCount: chunks.length, responseBytes: 0 };
    },
    async complete() {
      return { ok: true };
    },
    async fail(input) {
      return { finalFailure: true, reason: input.failure.retryable ? "budget_exhausted" : "permanent_failure", nextRetryAt: null };
    },
  };
}
