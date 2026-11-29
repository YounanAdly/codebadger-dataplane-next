interface RetryOptions {
  model?: string;
  phase?: string;
  batchIndex?: number;
  batchCount?: number;
  signal?: AbortSignal;
  wait?: (milliseconds: number) => Promise<void>;
  traceId?: string;
  reviewFingerprint?: string;
  timeoutMs?: number;
  /** Override the provider default retry count. V5.2: AI retries are
   *  DISABLED — callers pass maxRetries: 0; the hook is kept for the
   *  durable attempt lifecycle (started/finished/retry/exhausted). */
  maxRetries?: number;
  /** Cap the cumulative wait across retries (planning uses ~15s so the
   *  deterministic fallback triggers fast instead of burning the budget). */
  waitBudgetMs?: number;
  /**
   * Durable AI-attempt lifecycle hook (V5.2 §4) — AWAITED so
   * `started` is durably persisted BEFORE the request is sent, and the
   * outcome (HTTP status / duration) is persisted immediately after.
   * kind: started → finished (2xx or HTTP failure) → retry_scheduled |
   * exhausted (final, non-retryable outcome).
   */
  onAttempt?: (info: {
    kind: "started" | "finished" | "retry_scheduled" | "exhausted";
    httpAttempt: number;
    status?: number;
    durationMs?: number;
    delayMs?: number;
    errorClass?: string;
  }) => void | Promise<void>;
}

type DebugLevel = "info" | "warn" | "error";

function debugLog(level: DebugLevel, fields: Record<string, unknown>): void {
  if (process.env.AI_REQUEST_DEBUG !== "1") return;
  const line = JSON.stringify({ source: "ai-request", ...fields });
  if (level === "error") console.error(line);
  else if (level === "warn") console.warn(line);
  else console.info(line);
}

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

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown>
    : {};
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function geminiQuota(body: string) {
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

function retryAfterMs(header: string | null): number {
  if (!header?.trim()) return 0;
  const seconds = Number(header);
  if (Number.isFinite(seconds)) return Math.max(0, Math.ceil(seconds * 1000));
  const date = Date.parse(header);
  return Number.isFinite(date) ? Math.max(0, date - Date.now()) : 0;
}

/** Retry temporary failures, but stop immediately for daily or unallocated quota. */
export async function fetchWithRetries(
  provider: string,
  doFetch: () => Promise<Response>,
  options: RetryOptions = {},
): Promise<Response> {
  const maxRetries = options.maxRetries ?? (provider === "gemini" ? 5 : 3);
  const waitBudgetMs = options.waitBudgetMs ?? 120_000;
  const wait = options.wait || ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const requestStartedAt = Date.now();
  let waitedMs = 0;
  let lastStatus = 0;
  let lastError = "";
  let attempts = 0;
  let requestedDelayMs = 0;
  let quota: ReturnType<typeof geminiQuota> | undefined;

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const attemptNumber = attempt + 1;
    const attemptStartedAt = Date.now();
    debugLog("info", {
      event: "provider_attempt_started",
      phase: options.phase ?? null,
      traceId: options.traceId ?? null,
      reviewFingerprint: options.reviewFingerprint ?? null,
      provider,
      model: options.model ?? null,
      attempt: attemptNumber,
      maxAttempts: maxRetries + 1,
      timeoutMs: options.timeoutMs ?? null,
    });

    let res: Response;
    // V5.2 §4: persist the attempt start BEFORE sending the request.
    await options.onAttempt?.({ kind: "started", httpAttempt: attemptNumber });
    try {
      res = await doFetch();
    } catch (error) {
      const durationMs = Date.now() - attemptStartedAt;
      const timeoutCause = classifyAbortCause(error, options.signal);
      const errorName = error instanceof Error ? error.name : "UnknownError";
      if (error && typeof error === "object") {
        try { Object.defineProperty(error, "timeoutCause", { value: timeoutCause, configurable: true }); } catch { /* diagnostics only */ }
      }
      console.error(`[ai-request] ${JSON.stringify({
        event: "provider_transport_failure",
        phase: options.phase ?? "unknown",
        batchIndex: options.batchIndex ?? null,
        batchCount: options.batchCount ?? null,
        provider,
        model: options.model ?? null,
        requestDurationMs: durationMs,
        timeoutMs: options.timeoutMs ?? null,
        timeoutCause,
        aiOutcome: "unknown",
        errorName,
      })}`);
      debugLog("error", {
        event: "provider_attempt_transport_error",
        phase: options.phase ?? null,
        traceId: options.traceId ?? null,
        reviewFingerprint: options.reviewFingerprint ?? null,
        provider,
        model: options.model ?? null,
        attempt: attemptNumber,
        durationMs,
        timeoutCause,
        errorName,
      });
      // Durable outcome for transport failures (network/timeout/abort).
      await options.onAttempt?.({
        kind: "finished",
        httpAttempt: attemptNumber,
        durationMs,
        errorClass: timeoutCause,
      });
      throw error;
    }
    attempts++;
    debugLog(res.ok ? "info" : "warn", {
      event: "provider_attempt_finished",
      phase: options.phase ?? null,
      traceId: options.traceId ?? null,
      reviewFingerprint: options.reviewFingerprint ?? null,
      provider,
      model: options.model ?? null,
      attempt: attemptNumber,
      status: res.status,
      ok: res.ok,
      durationMs: Date.now() - attemptStartedAt,
    });
    if (res.ok) {
      console.info(`[ai-request] ${JSON.stringify({
        event: "provider_response_received",
        phase: options.phase ?? "unknown",
        batchIndex: options.batchIndex ?? null,
        batchCount: options.batchCount ?? null,
        provider,
        model: options.model ?? null,
        httpStatus: res.status,
        requestDurationMs: Date.now() - attemptStartedAt,
        timeoutCause: "none",
        aiOutcome: "unknown",
      })}`);
      // Durable outcome for the successful HTTP attempt (tokens/finishReason
      // are attached by the caller's higher-level outcome event).
      await options.onAttempt?.({
        kind: "finished",
        httpAttempt: attemptNumber,
        status: res.status,
        durationMs: Date.now() - attemptStartedAt,
        errorClass: undefined,
      });
      return res;
    }

    lastStatus = res.status;
    lastError = await res.text().catch(() => "");
    quota = provider === "gemini" && lastStatus === 429 ? geminiQuota(lastError) : undefined;
    if (quota?.zero || quota?.daily) break;
    const isTransient = [429, 500, 502, 503, 504].includes(lastStatus);
    if (!isTransient) break;

    requestedDelayMs = Math.max(retryAfterMs(res.headers.get("retry-after")), quota?.retryDelayMs || 0);
    if (attempt === maxRetries) break;
    const delayMs = requestedDelayMs || Math.pow(2, attempt + 1) * 1000 + Math.floor(Math.random() * 800);
    // Never retry sooner than Google asks; leave time for the review to finish.
    if (delayMs > 60_000 || waitedMs + delayMs > waitBudgetMs) break;
    console.warn(`[${provider}]${options.phase ? ` ${options.phase}` : ""} ${lastStatus} — retrying in ${delayMs}ms (retry ${attempt + 1}/${maxRetries})`);
    // Durable failed attempt + retry decision (V5.2 §4).
    await options.onAttempt?.({
      kind: "finished",
      httpAttempt: attemptNumber,
      status: lastStatus,
      durationMs: Date.now() - attemptStartedAt,
      errorClass: `http_${lastStatus}`,
    });
    await options.onAttempt?.({
      kind: "retry_scheduled",
      httpAttempt: attemptNumber,
      status: lastStatus,
      delayMs,
      errorClass: `http_${lastStatus}`,
    });
    debugLog("warn", {
      event: "provider_retry_scheduled",
      phase: options.phase ?? null,
      traceId: options.traceId ?? null,
      reviewFingerprint: options.reviewFingerprint ?? null,
      provider,
      model: options.model ?? null,
      status: lastStatus,
      retry: attemptNumber,
      maxRetries,
      delayMs,
      quotaClass: quota?.zero ? "unallocated" : quota?.daily ? "daily_limit" : quota ? "rate_limit" : null,
    });
    await wait(delayMs);
    waitedMs += delayMs;
  }

  debugLog("error", {
    event: "provider_request_failed",
    phase: options.phase ?? null,
    traceId: options.traceId ?? null,
    reviewFingerprint: options.reviewFingerprint ?? null,
    provider,
    model: options.model ?? null,
    attempts,
    status: lastStatus || null,
    retryDelayMs: requestedDelayMs || null,
    quotaClass: quota?.zero ? "unallocated" : quota?.daily ? "daily_limit" : quota ? "rate_limit" : null,
  });

  // Durable final outcome for the last HTTP attempt (V5.2 §4): exhausted —
  // the caller records the failure and STOPS (no automatic AI retries).
  await options.onAttempt?.({
    kind: "exhausted",
    httpAttempt: attempts,
    status: lastStatus || undefined,
    errorClass: lastStatus === 429 ? "rate_limit_429" : lastStatus ? `http_${lastStatus}` : "unknown",
  });
  console.error(`[ai-request] ${JSON.stringify({
    event: "provider_response_failed",
    phase: options.phase ?? "unknown",
    batchIndex: options.batchIndex ?? null,
    batchCount: options.batchCount ?? null,
    provider,
    model: options.model ?? null,
    httpStatus: lastStatus || null,
    requestDurationMs: Date.now() - requestStartedAt,
    timeoutCause: "none_http_response",
    aiOutcome: "failed",
  })}`);

  if (lastStatus === 429) {
    const name = options.model ? `${provider} (${options.model})` : provider;
    const reason = quota?.zero ? "has no allocated quota" : quota?.daily ? "daily quota exhausted" : "rate limit exceeded";
    const action = quota?.zero
      ? "Choose a model with available quota in AI Studio or enable billing."
      : quota?.daily
        ? "Wait for the daily reset at midnight Pacific Time, choose a model with remaining quota, or enable billing."
        : `Wait${requestedDelayMs ? ` at least ${Math.ceil(requestedDelayMs / 1000)}s` : " for quota to recover"} before retrying; reduce review size or frequency.`;
    throw Object.assign(new Error(
      `${name} ${reason} (429; ${attempts} request attempt${attempts === 1 ? "" : "s"}). ${action}`
    ), { status: lastStatus });
  }
  throw Object.assign(new Error(`${provider} request failed with HTTP ${lastStatus}.`), { status: lastStatus });
}
