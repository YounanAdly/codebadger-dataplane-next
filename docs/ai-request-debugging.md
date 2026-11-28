# AI request diagnostics

Use these temporary environment variables for a controlled review run:

| Variable | Value | Purpose |
| --- | --- | --- |
| `GEMINI_MODEL` | `gemini-3.6-flash` | Selects Gemini 3.6 Flash for the data-plane REST request. |
| `AI_REQUEST_DEBUG` | `1` | Emits correlated webhook, prompt-size, provider-attempt, retry, and token-usage records. |
| `GEMINI_REQUEST_TIMEOUT_MS` | Optional; defaults to `120000` | Bounds one Gemini request and records a timeout as a transport failure. Values are clamped to 1,000–240,000 ms. |

The logs intentionally omit webhook bodies, diffs, prompts, API keys, and model
output. They include GitLab delivery/event IDs, a per-delivery `traceId`, the
MR/revision `reviewFingerprint`, diff and prompt character counts, provider,
model, attempt number, HTTP status, retry delay, and safe quota identifiers.
Successful Gemini responses also log `promptTokenCount`,
`candidatesTokenCount`, `thoughtsTokenCount`, `totalTokenCount`, and
`responseId` when the model returns them.

## Reading a trace

- Repeated `webhook_received` events with the same `deliveryId` indicate a
  redelivery. Different delivery IDs with the same `reviewFingerprint` indicate
  separate events for the same MR revision. The fingerprint is diagnostic only;
  it does not currently prevent duplicate reviews.
- Increasing `attempt` values under one `traceId`, accompanied by
  `provider_retry_scheduled`, are retries inside one model request. The record
  includes the response status, parsed quota detail, and selected delay.
- A `provider_attempt_started` record with no matching finished, transport
  error, or timeout record identifies an incomplete request trace. The timeout
  bounds the Gemini fetch so it can produce a terminal transport-error record.
- `review_failed.stage` identifies whether the failure occurred while checking
  project state, reporting a skip, loading credentials, resolving the revision,
  fetching the MR diff, reviewing with AI, publishing the summary, or reporting
  the review.
- Prompt and diff character counts help explain a large successful request.
  For rate-limit failures, use the recorded quota metric/details together with
  the provider dashboard; failed responses may not include token usage metadata.

Disable `AI_REQUEST_DEBUG` after collecting the trace. Keep the trace records
with the corresponding provider dashboard time range and GitLab webhook event
history.
