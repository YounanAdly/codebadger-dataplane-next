// src/lib/reviewer-core/ai-operation.ts
/**
 * The ONE place a provider request is made on behalf of a review.
 *
 * `runAiOperation` performs at most ONE provider attempt per call and never
 * sleeps or loops. Retrying is the Control Plane's job: it counts every
 * attempt (6 per logical operation), schedules the next one durably
 * (`retry_wait` + `nextRetryAt`) and the Worker Cron resumes the run when it
 * is due. Consequently there is exactly one retry authority for every
 * provider — no transport-level retries exist anywhere else.
 *
 * Attempt lifecycle:
 *   deadline gate → begin (attempt counted, CP decides) →
 *     use_saved_response : parse the stored response, ZERO provider requests
 *     wait / fail        : throw AiOperationDeferred / AiOperationFailed
 *     send / continue    : preflight → one provider request (Gemini streamed,
 *                          partial output persisted as it arrives) →
 *                          complete (response saved BEFORE parsing) → parse
 *   any failure → classify → fail (CP schedules retry or ends the operation)
 */
import { randomUUID } from "node:crypto";
import { LeaseLostError } from "./review-checkpoints.ts";
import {
  AiAttemptError,
  AiDeadlineError,
  AiOperationDeferred,
  AiOperationFailed,
  AiPersistenceError,
  classifyTransportFailure,
  type AiFailureInfo,
} from "./ai-errors.ts";
import { modelFor, preflightAiRequest, resolveAiConfig, type AiPhase } from "./ai-capabilities.ts";
import type { AiAttemptStore, AiOperationIdentityRef, AiUsage, BeginDecision, ChunkInput } from "./ai-store.ts";
import { assessTransportResult, sendProviderRequest, type TransportResult } from "./provider-transport.ts";

type Env = Record<string, string | undefined>;

export interface AiExecutionContext {
  store: AiAttemptStore;
  /** Run-level identity (null for the PR-title operation). */
  identity: Omit<AiOperationIdentityRef, "batchIndex" | "phase"> | null;
  /** Aborts in-flight provider calls when the run lease is lost. */
  externalAbort?: AbortSignal;
  /** Epoch ms: soft deadline of THIS invocation. Attempts are not started
   *  without `minAttemptWindowMs` left and are cut at the deadline. */
  deadlineAt?: number;
  minAttemptWindowMs?: number;
  /** Override: total cap for one provider request. */
  attemptTimeoutMs?: number;
  streaming?: boolean;
  fetchImpl?: typeof fetch;
  now?: () => number;
  env?: Env;
}

export interface AiContinuationSpec {
  /** Build the continuation prompt from the persisted partial text, or null
   *  when nothing is salvageable (a plain re-send is then used). */
  build(partialText: string): { system: string; user: string } | null;
  /** Merge partial + continuation output into the final response text. */
  merge(partialText: string, continuationText: string): string | null;
}

export interface AiOperationSpec<T> {
  phase: AiPhase;
  batchIndex: number;
  batchCount?: number;
  system: string;
  user: string;
  parse(text: string): T;
  continuation?: AiContinuationSpec;
}

export interface AiOperationResult<T> {
  value: T;
  /** CP attempt id — pass to the checkpoint write so it is marked checkpointed. */
  attemptId: string;
  provider: string;
  model: string;
  source: "new_response" | "saved_response";
  durationMs: number;
  usage: AiUsage;
}

function envNumber(env: Env, name: string, fallback: number, min: number, max: number): number {
  const value = Number(env[name]);
  return Number.isFinite(value) && value > 0 ? Math.min(max, Math.max(min, Math.floor(value))) : fallback;
}

export function defaultMinAttemptWindowMs(env: Env = process.env): number {
  return envNumber(env, "AI_MIN_ATTEMPT_WINDOW_MS", 60_000, 1_000, 600_000);
}

function streamingEnabled(ctx: AiExecutionContext, env: Env): boolean {
  if (ctx.streaming !== undefined) return ctx.streaming;
  // Streaming exists to persist partial output; without a durable store there
  // is nothing to persist, so single-shot generateContent is used.
  return ctx.store.durable && env.AI_STREAMING !== "0";
}

function throwIfLeaseLost(signal: AbortSignal | undefined): void {
  if (!signal?.aborted) return;
  const reason = signal.reason;
  if (reason instanceof LeaseLostError) throw reason;
  if (reason && typeof reason === "object" && (reason as { name?: string }).name === "LeaseLostError") throw reason;
}

// ── streaming chunk persistence ─────────────────────────────────────────────

interface ChunkPersister {
  push(delta: string): void;
  /** Persist whatever is buffered and wait for in-flight writes (failure path). */
  flushAll(): Promise<void>;
  /** Stop persisting; the complete response supersedes the chunks. */
  settle(): Promise<void>;
  readonly state: { hasText: boolean; healthy: boolean; leaseLost: LeaseLostError | null; chunkCount: number };
}

function createChunkPersister(store: AiAttemptStore, attemptId: string, env: Env): ChunkPersister {
  const minBytes = envNumber(env, "AI_STREAM_PERSIST_MIN_BYTES", 8 * 1024, 256, 256 * 1024);
  const maxDelayMs = envNumber(env, "AI_STREAM_PERSIST_MAX_DELAY_MS", 3_000, 200, 30_000);
  const state = { hasText: false, healthy: true, leaseLost: null as LeaseLostError | null, chunkCount: 0 };
  let buffer = "";
  let bufferBytes = 0;
  let seq = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let chain: Promise<void> = Promise.resolve();
  let halted = !store.durable;

  const clearTimer = () => { if (timer) { clearTimeout(timer); timer = undefined; } };

  const enqueue = () => {
    clearTimer();
    if (!buffer) return;
    const chunk: ChunkInput = { seq: ++seq, content: buffer };
    buffer = "";
    bufferBytes = 0;
    if (halted) return;
    chain = chain.then(async () => {
      if (halted) return;
      try {
        await store.chunks(attemptId, [chunk]);
        state.chunkCount++;
      } catch (error) {
        halted = true;
        state.healthy = false;
        if (error instanceof LeaseLostError) state.leaseLost = error;
      }
    });
  };

  return {
    state,
    push(delta) {
      if (!delta) return;
      state.hasText = true;
      buffer += delta;
      bufferBytes += Buffer.byteLength(delta, "utf8");
      if (bufferBytes >= minBytes) enqueue();
      else if (!timer) timer = setTimeout(enqueue, maxDelayMs);
    },
    async flushAll() {
      enqueue();
      await chain;
    },
    async settle() {
      clearTimer();
      buffer = "";
      bufferBytes = 0;
      halted = true; // late writes would be rejected as the attempt closes
      await chain;
    },
  };
}

// ── executor ────────────────────────────────────────────────────────────────

function isoIn(ms: number, now: number): string {
  return new Date(now + ms).toISOString();
}

export async function runAiOperation<T>(ctx: AiExecutionContext, spec: AiOperationSpec<T>): Promise<AiOperationResult<T>> {
  const env = ctx.env ?? process.env;
  const now = ctx.now ?? Date.now;
  throwIfLeaseLost(ctx.externalAbort);

  // 1. Deadline gate — BEFORE begin, so an attempt that cannot finish is never
  //    started or counted. The run is interrupted and resumed by cron.
  const minWindowMs = ctx.minAttemptWindowMs ?? defaultMinAttemptWindowMs(env);
  if (ctx.deadlineAt !== undefined) {
    const remaining = ctx.deadlineAt - now();
    if (remaining < minWindowMs) {
      throw new AiDeadlineError(spec.phase, spec.batchIndex || undefined, remaining, minWindowMs);
    }
  }

  // 2. Resolve provider/model. A config problem is recorded as a permanent
  //    failed attempt (visible on the timeline) with ZERO provider requests.
  let configError: AiAttemptError | null = null;
  let provider: string;
  let model: string;
  try {
    const resolved = resolveAiConfig(env);
    provider = resolved.provider;
    model = resolved.model;
  } catch (error) {
    if (!(error instanceof AiAttemptError)) throw error;
    configError = error;
    provider = (env.AI_PROVIDER || "gemini").toLowerCase().slice(0, 60);
    model = modelFor(provider, env);
  }

  const identity: AiOperationIdentityRef | null = ctx.identity && spec.phase !== "title"
    ? { ...ctx.identity, batchIndex: spec.batchIndex, phase: spec.phase }
    : null;

  // 3. begin — the CP counts the attempt and decides what happens.
  const decision: BeginDecision = await ctx.store.begin({
    identity,
    provider,
    model,
    clientKey: randomUUID(),
    allowContinuation: !!spec.continuation,
  });
  const where = { phase: spec.phase, batchIndex: spec.batchIndex || undefined };

  switch (decision.action) {
    case "wait":
      throw new AiOperationDeferred({ nextRetryAt: decision.nextRetryAt, ...where });
    case "fail":
      throw new AiOperationFailed({
        permanent: decision.reason !== "budget_exhausted",
        reason: decision.reason,
        errorClass: decision.errorClass ?? decision.reason,
        detail: decision.detail ?? undefined,
        ...where,
      });
    case "use_saved_response": {
      // Zero provider requests: the response was received earlier and saved.
      const saved = decision.response;
      let text = saved.text;
      if (saved.continuationOf && spec.continuation) {
        const merged = spec.continuation.merge(saved.continuationOf.text, text);
        if (!merged) {
          return failAttempt(ctx, spec, decision.attempt.id, { errorClass: "continuation_merge_failed", retryable: true, outcome: "unusable_output", detail: "saved continuation could not be merged with its partial response" }, now());
        }
        text = merged;
      }
      try {
        const value = spec.parse(text);
        console.info(`[ai] phase=${spec.phase} batch=${spec.batchIndex} source=saved_response requests=0`);
        return { value, attemptId: decision.attempt.id, provider, model, source: "saved_response", durationMs: saved.durationMs ?? 0, usage: saved.usage };
      } catch (error) {
        return failAttempt(ctx, spec, decision.attempt.id, unusableFrom(error), now());
      }
    }
    case "send":
    case "continue":
      break;
  }

  const attemptId = decision.attempt.id;
  const startedAt = now();

  // 4. Preflight — permanent config failures never reach the provider.
  if (configError) return failAttempt(ctx, spec, attemptId, configError.info, startedAt);
  try {
    preflightAiRequest({ provider, model }, spec.phase, env);
  } catch (error) {
    if (error instanceof AiAttemptError) return failAttempt(ctx, spec, attemptId, error.info, startedAt);
    throw error;
  }

  // 5. Build the prompt (contextual continuation when partial output exists).
  let system = spec.system;
  let user = spec.user;
  let partialPrefix: string | null = null;
  if (decision.action === "continue" && spec.continuation) {
    const built = spec.continuation.build(decision.partial.text);
    if (built) {
      system = built.system;
      user = built.user;
      partialPrefix = decision.partial.text;
    }
  }

  // 6. One provider request, bounded by the invocation deadline.
  const streaming = streamingEnabled(ctx, env) && provider === "gemini";
  const capMs = ctx.attemptTimeoutMs ?? (streaming
    ? envNumber(env, "AI_ATTEMPT_MAX_MS", 240_000, 5_000, 600_000)
    : envNumber(env, "GEMINI_REQUEST_TIMEOUT_MS", 120_000, 1_000, 240_000));
  const remaining = ctx.deadlineAt !== undefined ? ctx.deadlineAt - now() : Number.POSITIVE_INFINITY;
  const timeoutMs = Math.max(1_000, Math.min(capMs, remaining));
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const signal = ctx.externalAbort ? AbortSignal.any([timeoutSignal, ctx.externalAbort]) : timeoutSignal;

  const persister = createChunkPersister(ctx.store, attemptId, env);
  let result: TransportResult;
  try {
    result = await sendProviderRequest({
      provider,
      model,
      system,
      user,
      phase: spec.phase,
      signal,
      idleTimeoutMs: envNumber(env, "AI_STREAM_IDLE_TIMEOUT_MS", 90_000, 1_000, 300_000),
      onText: streaming ? (delta) => persister.push(delta) : undefined,
      fetchImpl: ctx.fetchImpl,
      streaming,
    });
  } catch (error) {
    throwIfLeaseLost(ctx.externalAbort);
    let info: AiFailureInfo;
    if (error instanceof AiAttemptError) info = error.info;
    else {
      const classified = classifyTransportFailure(error, signal, { streamed: persister.state.hasText });
      if (classified === "lease_lost") throw error;
      info = classified;
    }
    // Keep everything received so far for contextual continuation.
    if (persister.state.hasText) {
      await persister.flushAll().catch(() => undefined);
      throwIfLeaseLost(ctx.externalAbort);
      if (persister.state.leaseLost) throw persister.state.leaseLost;
      if (info.retryable && ["timeout", "network", "other"].includes(info.outcome)) {
        info = { ...info, outcome: "stream_interrupted" };
      }
    }
    return failAttempt(ctx, spec, attemptId, { ...info, durationMs: now() - startedAt }, startedAt);
  }
  await persister.settle();
  throwIfLeaseLost(ctx.externalAbort);
  if (persister.state.leaseLost) throw persister.state.leaseLost;
  const durationMs = now() - startedAt;

  // 7. Save the COMPLETE response BEFORE parsing it. A response that cannot
  //    be saved is never trusted: the CP did not record it, so the attempt is
  //    reported as failed (retryable) instead of being parsed untracked.
  let saveFailure: AiFailureInfo | null = null;
  if (result.text.trim()) {
    let saved = await ctx.store.complete({
      attemptId,
      text: result.text,
      finishReason: result.finishReason,
      httpStatus: result.httpStatus,
      durationMs,
      usage: result.usage,
    });
    if (!saved.ok && saved.reason === "chunk_mismatch") {
      // Defensive: re-send the full text instead of assembling chunks.
      saved = await ctx.store.complete({ attemptId, text: result.text, finishReason: result.finishReason, httpStatus: result.httpStatus, durationMs, usage: result.usage });
    }
    if (!saved.ok) {
      saveFailure = { errorClass: "response_too_large", retryable: false, outcome: "unusable_output", httpStatus: result.httpStatus, detail: "response exceeds the maximum storable size" };
    }
  }
  if (saveFailure) return failAttempt(ctx, spec, attemptId, { ...saveFailure, durationMs, usage: result.usage }, startedAt);

  // 8. Interpret the finish reason (truncated → continuation next attempt).
  const assessment = assessTransportResult(result);
  if (assessment) {
    return failAttempt(ctx, spec, attemptId, { ...assessment, durationMs, usage: result.usage }, startedAt);
  }

  // 9. Parse. Merge with the partial prefix for a continuation attempt.
  let responseText = result.text;
  if (partialPrefix !== null && spec.continuation) {
    const merged = spec.continuation.merge(partialPrefix, responseText);
    if (!merged) {
      return failAttempt(ctx, spec, attemptId, { errorClass: "continuation_merge_failed", retryable: true, outcome: "unusable_output", httpStatus: result.httpStatus, durationMs, usage: result.usage, detail: "continuation output could not be merged with the partial response" }, startedAt);
    }
    responseText = merged;
  }
  try {
    const value = spec.parse(responseText);
    console.info(`[ai] phase=${spec.phase} batch=${spec.batchIndex} provider=${provider} model=${model} attempt=${decision.attempt.cycleOrdinal} requests=1 durationMs=${durationMs} finish=${result.finishReason ?? "unknown"} streaming=${streaming}`);
    return { value, attemptId, provider, model, source: "new_response", durationMs, usage: result.usage };
  } catch (error) {
    return failAttempt(ctx, spec, attemptId, { ...unusableFrom(error), httpStatus: result.httpStatus, durationMs, usage: result.usage }, startedAt);
  }
}

function unusableFrom(error: unknown): AiFailureInfo {
  const message = error instanceof Error ? error.message : String(error);
  // Parse diagnostics are structural fingerprints only (no response content).
  return { errorClass: "json_rejected", retryable: true, outcome: "unusable_output", detail: message.slice(0, 500) };
}

/**
 * Report a failed attempt and translate the CP's decision into the exception
 * the runner understands. ALWAYS throws.
 */
async function failAttempt<T>(
  ctx: AiExecutionContext,
  spec: AiOperationSpec<T>,
  attemptId: string,
  failure: AiFailureInfo & { durationMs?: number; usage?: AiUsage | null },
  startedAt: number,
): Promise<never> {
  const now = ctx.now ?? Date.now;
  const decision = await ctx.store.fail({
    attemptId,
    failure: { ...failure, durationMs: failure.durationMs ?? Math.max(0, now() - startedAt) },
  });
  console.warn(`[ai] phase=${spec.phase} batch=${spec.batchIndex} attempt failed errorClass=${failure.errorClass} retryable=${failure.retryable} httpStatus=${failure.httpStatus ?? "none"} final=${decision.finalFailure}`);
  const where = { phase: spec.phase, batchIndex: spec.batchIndex || undefined };
  if (decision.finalFailure) {
    throw new AiOperationFailed({
      permanent: !failure.retryable || decision.reason === "permanent_failure",
      reason: decision.reason ?? (failure.retryable ? "budget_exhausted" : "permanent_failure"),
      errorClass: failure.errorClass,
      detail: failure.detail,
      ...where,
    });
  }
  throw new AiOperationDeferred({
    nextRetryAt: decision.nextRetryAt ?? isoIn(30_000, now()),
    errorClass: failure.errorClass,
    ...where,
  });
}

export { AiPersistenceError };
