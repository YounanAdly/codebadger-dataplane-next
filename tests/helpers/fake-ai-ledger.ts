// tests/helpers/fake-ai-ledger.ts
// In-memory stand-in for the Control Plane AI attempt ledger. It implements the
// documented /api/ingest/review-ai/* contract (6 attempts per cycle, durable
// retry_wait, saved responses, partial-response continuation) so the Data
// Plane executor can be tested end to end WITHOUT a database. The real server
// semantics are covered by the Control Plane's own test-suite.
import { LeaseLostError } from "../../src/lib/reviewer-core/review-checkpoints.ts";
import type {
  AiAttemptStore,
  BeginDecision,
  BeginInput,
  ChunkInput,
  CompleteInput,
  FailDecision,
  FailInput,
} from "../../src/lib/reviewer-core/ai-store.ts";

interface Attempt {
  id: string;
  ordinal: number;
  state: "in_flight" | "response_received" | "failed_retryable" | "failed_permanent" | "partial_response" | "unknown" | "checkpointed";
  clientKey: string;
  text: string | null;
  finishReason: string | null;
  chunks: Map<number, string>;
  continuationOf: string | null;
}

interface Operation {
  key: string;
  state: "none" | "retry_wait" | "exhausted" | "failed_permanent";
  cycleAttempts: number;
  nextRetryAt: number | null;
  attempts: Attempt[];
  lastErrorClass: string | null;
}

export const MAX_ATTEMPTS = 6;
const BASE_DELAY_MS = 30_000;

export class FakeAiLedger implements AiAttemptStore {
  readonly durable = true;
  now = 1_700_000_000_000;
  readonly ops = new Map<string, Operation>();
  readonly calls: Array<{ kind: string; detail?: unknown }> = [];
  /** Set to simulate a lease that was taken over. */
  leaseLost = false;
  /** Fail the next N complete() calls with a persistence error. */
  failCompleteTimes = 0;
  private counter = 0;

  private key(input: BeginInput): string {
    const id = input.identity;
    return id ? `${id.repositoryId}|${id.prNumber}|${id.revisionFingerprint}|${id.configHash}|${id.phase}|${id.batchIndex}` : "title";
  }

  op(identityKey?: string): Operation {
    const found = identityKey ? this.ops.get(identityKey) : [...this.ops.values()][0];
    if (!found) throw new Error("operation not found");
    return found;
  }

  advance(ms: number) { this.now += ms; }

  private findAttempt(attemptId: string): { op: Operation; attempt: Attempt } {
    for (const op of this.ops.values()) {
      const attempt = op.attempts.find((a) => a.id === attemptId);
      if (attempt) return { op, attempt };
    }
    throw new Error(`attempt ${attemptId} not found`);
  }

  private view(op: Operation) {
    return { state: op.state, cycleAttempts: op.cycleAttempts, maxAttempts: MAX_ATTEMPTS, nextRetryAt: op.nextRetryAt ? new Date(op.nextRetryAt).toISOString() : null };
  }

  async begin(input: BeginInput): Promise<BeginDecision> {
    this.calls.push({ kind: "begin" });
    if (this.leaseLost) throw new LeaseLostError("ai_begin_stale_ownership");
    const key = this.key(input);
    let op = this.ops.get(key);
    if (!op) {
      op = { key, state: "none", cycleAttempts: 0, nextRetryAt: null, attempts: [], lastErrorClass: null };
      this.ops.set(key, op);
    }
    // idempotent begin
    const existing = op.attempts.find((a) => a.clientKey === input.clientKey);
    if (existing) return { action: "send", attempt: { id: existing.id, cycleOrdinal: existing.ordinal }, operation: this.view(op) };

    if (op.state === "failed_permanent") return { action: "fail", operation: this.view(op), reason: "permanent_failure", errorClass: op.lastErrorClass, detail: null };
    if (op.state === "exhausted") return { action: "fail", operation: this.view(op), reason: "budget_exhausted", errorClass: op.lastErrorClass, detail: null };
    if (op.state === "retry_wait" && op.nextRetryAt && op.nextRetryAt > this.now) {
      return { action: "wait", operation: this.view(op), nextRetryAt: new Date(op.nextRetryAt).toISOString() };
    }
    // A complete response that was never consumed is reused — zero requests.
    const saved = [...op.attempts].reverse().find((a) => a.state === "response_received" && a.text !== null);
    if (saved) {
      const parent = saved.continuationOf;
      return {
        action: "use_saved_response",
        attempt: { id: saved.id, cycleOrdinal: saved.ordinal },
        operation: this.view(op),
        response: { text: saved.text as string, finishReason: saved.finishReason, usage: { reported: false }, httpStatus: 200, durationMs: 1, continuationOf: parent ? { text: parent, sourceAttemptId: "x" } : null },
      };
    }
    // Open attempts of a dead worker are recovered as partial/unknown.
    const open = op.attempts.filter((a) => a.state === "in_flight");
    for (const dead of open) {
      dead.state = dead.chunks.size > 0 ? "partial_response" : "unknown";
    }
    const partial = [...op.attempts].reverse().find((a) => a.state === "partial_response");
    if (op.cycleAttempts >= MAX_ATTEMPTS) {
      op.state = "exhausted";
      return { action: "fail", operation: this.view(op), reason: "budget_exhausted", errorClass: op.lastErrorClass, detail: null };
    }
    op.cycleAttempts++;
    const attempt: Attempt = {
      id: `att-${++this.counter}`, ordinal: op.cycleAttempts, state: "in_flight", clientKey: input.clientKey,
      text: null, finishReason: null, chunks: new Map(), continuationOf: null,
    };
    op.attempts.push(attempt);
    op.nextRetryAt = null;
    if (partial && input.allowContinuation) {
      const text = [...partial.chunks.entries()].sort((a, b) => a[0] - b[0]).map(([, c]) => c).join("") || partial.text || "";
      attempt.continuationOf = text;
      return { action: "continue", attempt: { id: attempt.id, cycleOrdinal: attempt.ordinal }, operation: this.view(op), partial: { text, source: "chunks", chunkCount: partial.chunks.size, sourceAttemptId: partial.id } };
    }
    return { action: "send", attempt: { id: attempt.id, cycleOrdinal: attempt.ordinal }, operation: this.view(op) };
  }

  async chunks(attemptId: string, chunks: ChunkInput[]) {
    this.calls.push({ kind: "chunks", detail: chunks.length });
    if (this.leaseLost) throw new LeaseLostError("ai_chunks_stale_ownership");
    const { attempt } = this.findAttempt(attemptId);
    for (const chunk of chunks) attempt.chunks.set(chunk.seq, chunk.content);
    return { persistedThroughSeq: Math.max(0, ...attempt.chunks.keys()), chunkCount: attempt.chunks.size, responseBytes: 0 };
  }

  async complete(input: CompleteInput) {
    this.calls.push({ kind: "complete" });
    if (this.failCompleteTimes > 0) {
      this.failCompleteTimes--;
      const { AiPersistenceError } = await import("../../src/lib/reviewer-core/ai-errors.ts");
      throw new AiPersistenceError("complete", 503);
    }
    const { attempt } = this.findAttempt(input.attemptId);
    attempt.text = input.text ?? [...attempt.chunks.entries()].sort((a, b) => a[0] - b[0]).map(([, c]) => c).join("");
    attempt.finishReason = input.finishReason;
    attempt.state = "response_received";
    attempt.chunks.clear();
    return { ok: true as const };
  }

  async fail(input: FailInput): Promise<FailDecision> {
    this.calls.push({ kind: "fail", detail: input.failure.errorClass });
    if (this.leaseLost) throw new LeaseLostError("ai_fail_stale_ownership");
    const { op, attempt } = this.findAttempt(input.attemptId);
    const failure = input.failure;
    op.lastErrorClass = failure.errorClass;
    if (!failure.retryable) {
      attempt.state = "failed_permanent";
      op.state = "failed_permanent";
      return { finalFailure: true, reason: "permanent_failure", nextRetryAt: null };
    }
    const keepPartial = failure.outcome === "stream_interrupted" || failure.outcome === "truncated_output";
    attempt.state = keepPartial && (attempt.chunks.size > 0 || attempt.text) ? "partial_response" : "failed_retryable";
    if (attempt.state === "partial_response" && attempt.text) {
      // the saved complete text becomes the continuation prefix
      attempt.chunks.set(1, attempt.text);
      attempt.text = null;
    }
    if (op.cycleAttempts >= MAX_ATTEMPTS) {
      op.state = "exhausted";
      return { finalFailure: true, reason: "budget_exhausted", nextRetryAt: null };
    }
    const backoff = Math.max(failure.retryAfterMs ?? 0, BASE_DELAY_MS * 2 ** (op.cycleAttempts - 1));
    op.state = "retry_wait";
    op.nextRetryAt = this.now + backoff;
    return { finalFailure: false, reason: null, nextRetryAt: new Date(op.nextRetryAt).toISOString() };
  }

  /** The caller checkpointed the result: the attempt is consumed. */
  markCheckpointed(attemptId: string) {
    const { op, attempt } = this.findAttempt(attemptId);
    attempt.state = "checkpointed";
    op.state = "none";
    op.cycleAttempts = 0;
  }
}
