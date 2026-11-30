import { AiOperationDeferred, AiOperationFailed } from "./ai-errors.ts";

type ProviderFailure = { provider: string; message: string; status?: number };

/** Failure classes that mean "the provider is temporarily unavailable". */
const TEMPORARY_PROVIDER_CLASSES = new Set([
  "provider_unavailable", "provider_overloaded", "provider_error", "provider_timeout",
  "provider_request_timeout", "rate_limited", "network_error",
]);

/** Keep private diagnostics on the server and carry an explicit outage code. */
export function allProvidersFailed(failures: ProviderFailure[]): Error {
  const unavailable = failures.length > 0 && failures.every((failure) => failure.status === 503);
  return Object.assign(new Error(`All AI providers failed → ${failures.map((failure) => `${failure.provider}: ${failure.message}`).join(" | ")}`.slice(0, 1500)), {
    status: unavailable ? 503 : 502,
    code: unavailable ? "AI_PROVIDER_UNAVAILABLE" : "AI_REVIEW_FAILED",
  });
}

export function localReviewFailure(error: unknown) {
  const unavailable =
    (error instanceof Error && "code" in error && error.code === "AI_PROVIDER_UNAVAILABLE") ||
    (error instanceof AiOperationFailed && TEMPORARY_PROVIDER_CLASSES.has(error.errorClass)) ||
    error instanceof AiOperationDeferred;
  return {
    status: unavailable ? 503 : 502,
    body: unavailable
      ? { error: "The AI provider is temporarily unavailable or experiencing high demand. Try the review again in a few minutes.", errorCode: "AI_PROVIDER_UNAVAILABLE" }
      : { error: "Local review failed. Check the configured AI provider.", errorCode: "AI_REVIEW_FAILED" },
  };
}
