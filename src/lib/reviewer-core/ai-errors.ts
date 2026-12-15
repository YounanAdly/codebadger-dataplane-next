// src/lib/reviewer-core/ai-errors.ts
/**
 * AI failure taxonomy — the single place that decides whether a failed AI
 * attempt is worth another attempt.
 *
 *   retryable : transient provider/network conditions (429 rate limit, 5xx,
 *               timeouts, dropped streams, truncated/unusable output).
 *   permanent : retrying cannot succeed — bad credentials, unknown model,
 *               invalid request, exhausted daily/zero quota, safety blocks,
 *               unsupported configuration. These consume exactly ONE attempt.
 *
 * The classification is only an input to the Control Plane, which owns the
 * retry budget (6 attempts per logical operation) and the schedule. Nothing
 * in the Data Plane retries or sleeps on its own.
 *
 * Provider response bodies and prompts are never copied into messages that
 * leave this module — only status codes, error classes and short enum words.
 */
import { InterruptedError } from "./review-checkpoints.ts";

export type AiFailureOutcome =
  | "http_error"
  | "timeout"
  | "network"
  | "stream_interrupted"
  | "unusable_output"
  | "truncated_output"
  | "config"
  | "other";

export interface AiFailureInfo {
  errorClass: string;
  retryable: boolean;
  outcome: AiFailureOutcome;
  httpStatus?: number;
  retryAfterMs?: number;
  finishReason?: string;
  /** Safe, short, content-free description (≤ 500 chars). */
  detail?: string;
}

/** A single AI attempt failed; carries the classification for the CP report. */
export class AiAttemptError extends Error {
  readonly info: AiFailureInfo;
  constructor(info: AiFailureInfo, options?: { cause?: unknown }) {
    super(info.detail || info.errorClass, options);
    this.name = "AiAttemptError";
    this.info = info;
  }
}

/** The operation must wait: the CP scheduled the next attempt for later. The
 *  runner finalizes the run as `retry_wait`; cron resumes it when due. */
export class AiOperationDeferred extends Error {
  readonly nextRetryAt: string;
  readonly phase: string;
  readonly batchIndex: number | undefined;
  readonly errorClass: string | undefined;
  constructor(input: { nextRetryAt: string; phase: string; batchIndex?: number; errorClass?: string }) {
    super(`AI ${input.phase}${input.batchIndex ? ` batch ${input.batchIndex}` : ""} deferred until ${input.nextRetryAt}`);
    this.name = "AiOperationDeferred";
    this.nextRetryAt = input.nextRetryAt;
    this.phase = input.phase;
    this.batchIndex = input.batchIndex;
    this.errorClass = input.errorClass;
  }
}

/** The operation failed for good: permanent error, or the 6-attempt budget is
 *  spent. Only an explicit user Resume/Retry creates a new cycle. */
export class AiOperationFailed extends Error {
  readonly permanent: boolean;
  readonly reason: string;
  readonly errorClass: string;
  readonly phase: string;
  readonly batchIndex: number | undefined;
  constructor(input: { permanent: boolean; reason: string; errorClass: string; phase: string; batchIndex?: number; detail?: string }) {
    super(`AI ${input.phase}${input.batchIndex ? ` batch ${input.batchIndex}` : ""} failed (${input.reason}: ${input.errorClass})${input.detail ? ` — ${input.detail}` : ""}`);
    this.name = "AiOperationFailed";
    this.permanent = input.permanent;
    this.reason = input.reason;
    this.errorClass = input.errorClass;
    this.phase = input.phase;
    this.batchIndex = input.batchIndex;
  }
}

/** Not enough invocation time left to START another provider attempt. The
 *  attempt is never begun (so it is not counted); the run is interrupted and
 *  resumed by the next cron tick. */
export class AiDeadlineError extends InterruptedError {
  constructor(phase: string, batchIndex: number | undefined, remainingMs: number, minWindowMs: number) {
    super(`not enough invocation time to start an AI attempt (${Math.max(0, Math.round(remainingMs / 1000))}s left, ${Math.round(minWindowMs / 1000)}s required)`, phase, batchIndex);
    this.name = "AiDeadlineError";
  }
}

/** The control plane could not durably record the AI attempt lifecycle. The
 *  engine must stop rather than send (or trust) untracked AI traffic. */
export class AiPersistenceError extends Error {
  readonly step: string;
  readonly status: number | undefined;
  constructor(step: string, status?: number, message?: string) {
    super(message ?? `AI attempt persistence failed at ${step}${status ? ` (HTTP ${status})` : ""}`);
    this.name = "AiPersistenceError";
    this.step = step;
    this.status = status;
  }
}

// ── abort / transport classification ────────────────────────────────────────

export function classifyAbortCause(error: unknown, signal?: AbortSignal): string {
  const reason = signal?.aborted ? signal.reason : undefined;
  const reasonName = reason && typeof reason === "object" && "name" in reason
    ? String((reason as { name?: unknown }).name)
    : "";
  if (reasonName === "TimeoutError") return "provider_request_timeout";
  if (reasonName === "LeaseLostError") return "lease_lost";
  if (signal?.aborted) return "external_abort";
  if (error instanceof Error && error.name === "TimeoutError") return "timeout_signal_unattributed";
  if (error instanceof Error && /timeout/i.test(error.message)) return "timeout_unattributed";
  return "transport_error";
}

const NETWORK_CODES = new Set([
  "ECONNRESET", "ECONNREFUSED", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "EPIPE", "ECONNABORTED",
  "UND_ERR_SOCKET", "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "UND_ERR_CLOSED",
]);

function errorCode(error: unknown): string {
  const direct = error && typeof error === "object" && "code" in error ? String((error as { code?: unknown }).code) : "";
  if (direct) return direct;
  const cause = error && typeof error === "object" && "cause" in error ? (error as { cause?: unknown }).cause : undefined;
  return cause && typeof cause === "object" && "code" in cause ? String((cause as { code?: unknown }).code) : "";
}

/**
 * Classify a thrown transport failure (fetch rejection, aborted stream).
 * Returns "lease_lost" when the external lease abort fired — the caller must
 * stop without recording a provider failure.
 */
export function classifyTransportFailure(error: unknown, signal?: AbortSignal, options: { streamed?: boolean } = {}): AiFailureInfo | "lease_lost" {
  const cause = classifyAbortCause(error, signal);
  if (cause === "lease_lost") return "lease_lost";
  if (cause === "provider_request_timeout" || cause.startsWith("timeout")) {
    return {
      errorClass: options.streamed ? "stream_idle_timeout" : "provider_request_timeout",
      retryable: true,
      outcome: options.streamed ? "stream_interrupted" : "timeout",
      detail: "provider request timed out",
    };
  }
  if (cause === "external_abort") {
    return { errorClass: "external_abort", retryable: true, outcome: "other", detail: "request aborted by the worker" };
  }
  const code = errorCode(error);
  if (NETWORK_CODES.has(code) || (error instanceof TypeError && /fetch failed|terminated|network/i.test(error.message))) {
    return {
      errorClass: options.streamed ? "stream_interrupted" : "network_error",
      retryable: true,
      outcome: options.streamed ? "stream_interrupted" : "network",
      detail: `network failure${code ? ` (${code})` : ""}`,
    };
  }
  return {
    errorClass: options.streamed ? "stream_interrupted" : "transport_error",
    retryable: true,
    outcome: options.streamed ? "stream_interrupted" : "other",
    detail: `transport failure (${error instanceof Error ? error.name : "unknown"})`,
  };
}

// ── HTTP classification ─────────────────────────────────────────────────────

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export interface GeminiQuotaInfo {
  zero: boolean;
  daily: boolean;
  retryDelayMs: number;
}

/** Parse a Gemini 429 body: zero/daily quota is permanent; per-minute is not. */
export function parseGeminiQuota(body: string): GeminiQuotaInfo {
  let parsed: unknown;
  try { parsed = JSON.parse(body); } catch { parsed = {}; }
  const error = record(record(parsed).error);
  const message = text(error.message) || body;
  const details = Array.isArray(error.details) ? error.details.map(record) : [];
  const violations = details.flatMap((detail) =>
    Array.isArray(detail.violations) ? detail.violations.map(record) : []
  );
  const zero = violations.some((violation) =>
    violation.quotaValue === 0 || violation.quotaValue === "0"
  ) || /\blimit:\s*0(?:\s|,|$)/i.test(message);
  const daily = error.code === "quota_exceeded" || violations.some((violation) =>
    /per[_\s-]?day|daily/i.test(`${text(violation.quotaId)} ${text(violation.quotaMetric)}`)
  ) || /requests?perday|tokens?perday|per[_\s-]day|daily quota/i.test(message);
  const retryDelayMs = details.reduce((longest, detail) => {
    const match = text(detail.retryDelay).match(/^(\d+(?:\.\d+)?)s$/);
    return match ? Math.max(longest, Math.ceil(Number(match[1]) * 1000)) : longest;
  }, 0);
  return { zero, daily, retryDelayMs };
}

export function parseRetryAfterHeader(header: string | null | undefined, now = Date.now()): number {
  if (!header?.trim()) return 0;
  const seconds = Number(header);
  if (Number.isFinite(seconds)) return Math.max(0, Math.ceil(seconds * 1000));
  const date = Date.parse(header);
  return Number.isFinite(date) ? Math.max(0, date - now) : 0;
}

function jsonErrorFields(body: string): { code: string; type: string; message: string } {
  let parsed: unknown;
  try { parsed = JSON.parse(body); } catch { parsed = {}; }
  const error = record(record(parsed).error);
  return { code: text(error.code), type: text(error.type), message: text(error.message) };
}

/**
 * Classify a non-2xx provider response. Never throws. For HTTP 503 only, a
 * sanitized, truncated snippet of the response body may be included in `detail`.
 */
/**
 * Produce a sanitized, truncated snippet of a provider error response body.
 * Used only for HTTP 503 diagnostics. Never includes raw request content,
 * credentials, or source code. Maximum `maxChars` characters.
 */
export function sanitizeProviderErrorDetail(body: string, maxChars = 500): string {
  if (!body || typeof body !== "string") return "";
  let sanitized = body;
  // Redact common credential / secret patterns.
  sanitized = sanitized.replace(/(api[_-]?key|token|authorization|secret|password|bearer)["']?\s*[:=]\s*["']?[^"'\s,}]+/gi, "$1: [redacted]");
  // Redact long opaque strings that look like keys or tokens (32+ chars).
  sanitized = sanitized.replace(/\b[A-Za-z0-9_\-]{32,}\b/g, "[redacted]");
  // Collapse whitespace.
  sanitized = sanitized.replace(/\s+/g, " ").trim();
  if (sanitized.length > maxChars) {
    sanitized = sanitized.slice(0, maxChars) + "…";
  }
  return sanitized;
}

export function classifyHttpFailure(
  provider: string,
  status: number,
  body: string,
  headers?: { get(name: string): string | null },
): AiFailureInfo {
  const retryAfter = parseRetryAfterHeader(headers?.get("retry-after"));
  const base = { outcome: "http_error" as const, httpStatus: status };

  if (status === 429) {
    if (provider === "gemini") {
      const quota = parseGeminiQuota(body);
      if (quota.zero) return { ...base, errorClass: "quota_unallocated", retryable: false, detail: "model has no allocated quota (HTTP 429)" };
      if (quota.daily) return { ...base, errorClass: "quota_daily_exhausted", retryable: false, detail: "daily quota exhausted (HTTP 429)" };
      const wait = Math.max(retryAfter, quota.retryDelayMs);
      return { ...base, errorClass: "rate_limited", retryable: true, retryAfterMs: wait || undefined, detail: "rate limit exceeded (HTTP 429)" };
    }
    const fields = jsonErrorFields(body);
    if (fields.code === "insufficient_quota" || fields.type === "insufficient_quota") {
      return { ...base, errorClass: "quota_exhausted", retryable: false, detail: "billing quota exhausted (HTTP 429)" };
    }
    return { ...base, errorClass: "rate_limited", retryable: true, retryAfterMs: retryAfter || undefined, detail: "rate limit exceeded (HTTP 429)" };
  }
  if (status === 408 || status === 425) {
    return { ...base, errorClass: "provider_timeout", retryable: true, retryAfterMs: retryAfter || undefined, detail: `provider asked to retry (HTTP ${status})` };
  }
  if (status === 529) {
    return { ...base, errorClass: "provider_overloaded", retryable: true, retryAfterMs: retryAfter || undefined, detail: "provider overloaded (HTTP 529)" };
  }
  if (status === 500 || status === 502 || status === 503 || status === 504) {
    const sanitized = status === 503 ? sanitizeProviderErrorDetail(body) : "";
    return {
      ...base,
      errorClass: status === 503 ? "provider_unavailable" : "provider_error",
      retryable: true,
      retryAfterMs: retryAfter || undefined,
      detail: sanitized ? `provider error (HTTP ${status}): ${sanitized}` : `provider error (HTTP ${status})`,
    };
  }
  if (status === 401 || status === 403) {
    return { ...base, errorClass: "authentication", retryable: false, detail: `credentials rejected (HTTP ${status})` };
  }
  if (status === 404) {
    return { ...base, errorClass: "model_not_found", retryable: false, detail: "model or endpoint not found (HTTP 404)" };
  }
  if (status === 413) {
    return { ...base, errorClass: "request_too_large", retryable: false, detail: "request too large (HTTP 413)" };
  }
  if (status === 400 || status === 422) {
    return { ...base, errorClass: "invalid_request", retryable: false, detail: `request rejected as invalid (HTTP ${status})` };
  }
  if (status >= 500) {
    return { ...base, errorClass: "provider_error", retryable: true, retryAfterMs: retryAfter || undefined, detail: `provider error (HTTP ${status})` };
  }
  return { ...base, errorClass: "client_error", retryable: false, detail: `request failed (HTTP ${status})` };
}

// ── finish-reason classification ────────────────────────────────────────────

export type FinishAssessment =
  | { kind: "ok" }
  | { kind: "truncated"; errorClass: string }
  | { kind: "blocked"; errorClass: string }
  | { kind: "unusable"; errorClass: string };

const BLOCKED_FINISH = new Set(["SAFETY", "RECITATION", "PROHIBITED_CONTENT", "BLOCKLIST", "SPII", "IMAGE_SAFETY", "content_filter", "refusal"]);
const TRUNCATED_FINISH = new Set(["MAX_TOKENS", "length", "max_tokens"]);

export function assessFinishReason(finishReason: string | null | undefined): FinishAssessment {
  if (!finishReason) return { kind: "ok" };
  if (TRUNCATED_FINISH.has(finishReason)) return { kind: "truncated", errorClass: "max_tokens" };
  if (BLOCKED_FINISH.has(finishReason)) return { kind: "blocked", errorClass: "content_blocked" };
  if (["OTHER", "MALFORMED_FUNCTION_CALL", "LANGUAGE", "FINISH_REASON_UNSPECIFIED", "UNEXPECTED_TOOL_CALL"].includes(finishReason)) {
    return { kind: "unusable", errorClass: `finish_${finishReason.toLowerCase()}` };
  }
  return { kind: "ok" };
}

export function failureInfo(info: AiFailureInfo): AiAttemptError {
  return new AiAttemptError({ ...info, detail: info.detail?.slice(0, 500) });
}

export function isAiAttemptError(error: unknown): error is AiAttemptError {
  return error instanceof AiAttemptError;
}
