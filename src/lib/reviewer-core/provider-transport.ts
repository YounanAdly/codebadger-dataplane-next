// src/lib/reviewer-core/provider-transport.ts
/**
 * Single-shot provider transports. Each call performs EXACTLY ONE HTTP request:
 * no internal retries, no sleeping, no model/provider fallback. Retry policy
 * lives in the Control Plane; the Data Plane only classifies and reports.
 *
 * Gemini is consumed over Server-Sent Events (`streamGenerateContent?alt=sse`)
 * so partial output can be persisted while the response is still arriving and
 * a connection that drops mid-response keeps what was already generated.
 * The API key travels in the `x-goog-api-key` header — never in the URL, so
 * it cannot leak through request logging.
 */
import { AiAttemptError, assessFinishReason, classifyHttpFailure, classifyTransportFailure, type AiFailureInfo } from "./ai-errors.ts";
import { generationConfigFor, type AiPhase } from "./ai-capabilities.ts";
import type { AiUsage } from "./ai-store.ts";

export interface TransportRequest {
  provider: string;
  model: string;
  system: string;
  user: string;
  phase: AiPhase;
  /** Combined abort: attempt deadline + lease loss. */
  signal: AbortSignal;
  /** Streaming only: receives each text delta as it arrives. */
  onText?: (delta: string) => void;
  /** Idle timeout between stream events (streaming only). */
  idleTimeoutMs: number;
  fetchImpl?: typeof fetch;
  streaming: boolean;
  /** Optional override for the provider's max output tokens (bounded by caller budget). */
  maxOutputTokens?: number;
}

export interface TransportResult {
  text: string;
  finishReason: string | null;
  httpStatus: number;
  usage: AiUsage;
  modelVersion?: string;
}

const GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models";

function geminiBody(request: TransportRequest): string {
  const config = generationConfigFor(request.model, request.phase);
  if (typeof request.maxOutputTokens === "number" && Number.isFinite(request.maxOutputTokens) && request.maxOutputTokens >= 1) {
    config.maxOutputTokens = Math.min(Number(config.maxOutputTokens) || request.maxOutputTokens, Math.floor(request.maxOutputTokens));
  }
  return JSON.stringify({
    systemInstruction: { parts: [{ text: request.system }] },
    contents: [{ role: "user", parts: [{ text: request.user }] }],
    generationConfig: config,
  });
}

function extractGeminiText(chunk: any): string {
  const parts = chunk?.candidates?.[0]?.content?.parts;
  if (!Array.isArray(parts)) return "";
  return parts
    .filter((part: any) => typeof part?.text === "string" && part.thought !== true)
    .map((part: any) => part.text as string)
    .join("");
}

function geminiUsage(meta: any): AiUsage {
  if (!meta || typeof meta !== "object") return { reported: false };
  const num = (value: unknown) => (Number.isFinite(Number(value)) && value !== null && value !== undefined ? Number(value) : null);
  return {
    reported: true,
    promptTokens: num(meta.promptTokenCount),
    outputTokens: num(meta.candidatesTokenCount),
    thoughtsTokens: num(meta.thoughtsTokenCount),
    totalTokens: num(meta.totalTokenCount),
  };
}

async function failFromResponse(provider: string, response: Response): Promise<never> {
  const body = await response.text().catch(() => "");
  throw new AiAttemptError(classifyHttpFailure(provider, response.status, body, response.headers));
}

function blockedByPrompt(chunk: any): AiFailureInfo | null {
  const reason = chunk?.promptFeedback?.blockReason;
  if (typeof reason === "string" && reason && !chunk?.candidates?.length) {
    return { errorClass: "content_blocked", retryable: false, outcome: "http_error", finishReason: reason, detail: `prompt blocked by provider (${reason})` };
  }
  return null;
}

// ── Gemini ──────────────────────────────────────────────────────────────────

async function geminiStream(request: TransportRequest): Promise<TransportResult> {
  const doFetch = request.fetchImpl ?? fetch;
  const idle = new AbortController();
  let idleFired = false;
  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  const armIdle = () => {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => { idleFired = true; idle.abort(new DOMException("stream idle", "TimeoutError")); }, request.idleTimeoutMs);
  };
  const signal = AbortSignal.any([request.signal, idle.signal]);
  let text = "";
  let sawText = false;
  try {
    armIdle();
    const response = await doFetch(
      `${GEMINI_BASE}/${encodeURIComponent(request.model)}:streamGenerateContent?alt=sse`,
      {
        method: "POST",
        headers: { "content-type": "application/json", "x-goog-api-key": process.env.GEMINI_API_KEY || "" },
        body: geminiBody(request),
        signal,
      },
    );
    if (!response.ok) return await failFromResponse("gemini", response);
    if (!response.body) throw new AiAttemptError({ errorClass: "empty_stream", retryable: true, outcome: "unusable_output", httpStatus: response.status, detail: "provider returned no response body" });

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let finishReason: string | null = null;
    let usageMeta: any = null;
    let modelVersion: string | undefined;

    const handleEvent = (rawEvent: string) => {
      const dataLines = rawEvent
        .split(/\r?\n/)
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).replace(/^ /, ""));
      if (dataLines.length === 0) return;
      const payload = dataLines.join("\n").trim();
      if (!payload || payload === "[DONE]") return;
      let chunk: any;
      try { chunk = JSON.parse(payload); } catch { return; }
      if (chunk?.error) {
        const status = Number(chunk.error.code) || 500;
        const info = classifyHttpFailure("gemini", status, JSON.stringify({ error: chunk.error }), undefined);
        throw new AiAttemptError(sawText ? { ...info, outcome: "stream_interrupted", errorClass: info.retryable ? "stream_error_event" : info.errorClass } : info);
      }
      const blocked = blockedByPrompt(chunk);
      if (blocked) throw new AiAttemptError(blocked);
      const delta = extractGeminiText(chunk);
      if (delta) {
        sawText = true;
        text += delta;
        request.onText?.(delta);
      }
      const reason = chunk?.candidates?.[0]?.finishReason;
      if (typeof reason === "string" && reason) finishReason = reason;
      if (chunk?.usageMetadata) usageMeta = chunk.usageMetadata;
      if (typeof chunk?.modelVersion === "string") modelVersion = chunk.modelVersion;
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      armIdle();
      buffer += decoder.decode(value, { stream: true });
      let boundary: RegExpExecArray | null;
      while ((boundary = /\r?\n\r?\n/.exec(buffer))) {
        const rawEvent = buffer.slice(0, boundary.index);
        buffer = buffer.slice(boundary.index + boundary[0].length);
        handleEvent(rawEvent);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) handleEvent(buffer);

    // A stream that ended without a finish reason was cut short by the
    // network or the provider — never treat it as a complete answer.
    if (!finishReason) {
      throw new AiAttemptError({
        errorClass: "stream_truncated",
        retryable: true,
        outcome: "stream_interrupted",
        httpStatus: response.status,
        detail: "stream ended without a finish reason",
      });
    }
    return { text, finishReason, httpStatus: response.status, usage: geminiUsage(usageMeta), modelVersion };
  } catch (error) {
    if (error instanceof AiAttemptError) throw error;
    const info = classifyTransportFailure(error, request.signal, { streamed: sawText || idleFired });
    if (info === "lease_lost") throw error;
    throw new AiAttemptError(idleFired ? { ...info, errorClass: "stream_idle_timeout", outcome: "stream_interrupted", detail: "no data from provider within the idle window" } : info, { cause: error });
  } finally {
    if (idleTimer) clearTimeout(idleTimer);
  }
}

async function geminiGenerate(request: TransportRequest): Promise<TransportResult> {
  const doFetch = request.fetchImpl ?? fetch;
  try {
    const response = await doFetch(`${GEMINI_BASE}/${encodeURIComponent(request.model)}:generateContent`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-goog-api-key": process.env.GEMINI_API_KEY || "" },
      body: geminiBody(request),
      signal: request.signal,
    });
    if (!response.ok) return await failFromResponse("gemini", response);
    const data = await response.json().catch(() => null);
    if (!data) throw new AiAttemptError({ errorClass: "provider_response_invalid_json", retryable: true, outcome: "unusable_output", httpStatus: response.status, detail: "provider response body was not JSON" });
    const blocked = blockedByPrompt(data);
    if (blocked) throw new AiAttemptError(blocked);
    const finishReason = data.candidates?.[0]?.finishReason;
    return {
      text: extractGeminiText(data),
      finishReason: typeof finishReason === "string" ? finishReason : null,
      httpStatus: response.status,
      usage: geminiUsage(data.usageMetadata),
      modelVersion: typeof data.modelVersion === "string" ? data.modelVersion : undefined,
    };
  } catch (error) {
    if (error instanceof AiAttemptError) throw error;
    const info = classifyTransportFailure(error, request.signal);
    if (info === "lease_lost") throw error;
    throw new AiAttemptError(info, { cause: error });
  }
}

// ── Other providers (non-streaming) ─────────────────────────────────────────

interface JsonRequestSpec {
  url: string;
  headers: Record<string, string>;
  body: unknown;
  extract: (data: any) => { text: string; finishReason: string | null; usage: AiUsage };
}

async function postJson(provider: string, request: TransportRequest, spec: JsonRequestSpec): Promise<TransportResult> {
  const doFetch = request.fetchImpl ?? fetch;
  try {
    const response = await doFetch(spec.url, {
      method: "POST",
      headers: { "content-type": "application/json", ...spec.headers },
      body: JSON.stringify(spec.body),
      signal: request.signal,
    });
    if (!response.ok) return await failFromResponse(provider, response);
    const data = await response.json().catch(() => null);
    if (!data) throw new AiAttemptError({ errorClass: "provider_response_invalid_json", retryable: true, outcome: "unusable_output", httpStatus: response.status, detail: "provider response body was not JSON" });
    const extracted = spec.extract(data);
    return { ...extracted, httpStatus: response.status };
  } catch (error) {
    if (error instanceof AiAttemptError) throw error;
    const info = classifyTransportFailure(error, request.signal);
    if (info === "lease_lost") throw error;
    throw new AiAttemptError(info, { cause: error });
  }
}

function chatCompletionsExtract(data: any) {
  const choice = data?.choices?.[0];
  const usage = data?.usage;
  return {
    text: typeof choice?.message?.content === "string" ? choice.message.content : "",
    finishReason: typeof choice?.finish_reason === "string" ? choice.finish_reason : null,
    usage: usage
      ? { reported: true, promptTokens: usage.prompt_tokens ?? null, outputTokens: usage.completion_tokens ?? null, totalTokens: usage.total_tokens ?? null }
      : { reported: false },
  };
}

function maxTokensForOther(phase: AiPhase): number {
  return phase === "title" ? 1024 : 8192;
}

async function openai(request: TransportRequest): Promise<TransportResult> {
  return postJson("openai", request, {
    url: "https://api.openai.com/v1/chat/completions",
    headers: { authorization: `Bearer ${process.env.OPENAI_API_KEY || ""}` },
    body: {
      model: request.model,
      temperature: request.phase === "title" ? 0.2 : 0.1,
      max_tokens: maxTokensForOther(request.phase),
      ...(request.phase === "title" ? {} : { response_format: { type: "json_object" } }),
      messages: [{ role: "system", content: request.system }, { role: "user", content: request.user }],
    },
    extract: chatCompletionsExtract,
  });
}

async function azureOpenai(request: TransportRequest): Promise<TransportResult> {
  const endpoint = (process.env.AZURE_OPENAI_ENDPOINT || "").replace(/\/+$/, "");
  const deployment = encodeURIComponent(process.env.AZURE_OPENAI_DEPLOYMENT || "");
  return postJson("azure-openai", request, {
    url: `${endpoint}/openai/deployments/${deployment}/chat/completions?api-version=2024-08-01-preview`,
    headers: { "api-key": process.env.AZURE_OPENAI_API_KEY || "" },
    body: {
      temperature: request.phase === "title" ? 0.2 : 0.1,
      max_tokens: maxTokensForOther(request.phase),
      ...(request.phase === "title" ? {} : { response_format: { type: "json_object" } }),
      messages: [{ role: "system", content: request.system }, { role: "user", content: request.user }],
    },
    extract: chatCompletionsExtract,
  });
}

async function anthropic(request: TransportRequest): Promise<TransportResult> {
  return postJson("anthropic", request, {
    url: "https://api.anthropic.com/v1/messages",
    headers: { "x-api-key": process.env.ANTHROPIC_API_KEY || "", "anthropic-version": "2023-06-01" },
    body: {
      model: request.model,
      max_tokens: maxTokensForOther(request.phase),
      temperature: request.phase === "title" ? 0.2 : 0.1,
      system: request.system,
      messages: [{ role: "user", content: request.user }],
    },
    extract: (data) => ({
      text: (Array.isArray(data?.content) ? data.content : [])
        .filter((block: any) => block?.type === "text" && typeof block.text === "string")
        .map((block: any) => block.text as string)
        .join("\n"),
      finishReason: typeof data?.stop_reason === "string" ? data.stop_reason : null,
      usage: data?.usage
        ? { reported: true, promptTokens: data.usage.input_tokens ?? null, outputTokens: data.usage.output_tokens ?? null, totalTokens: (data.usage.input_tokens ?? 0) + (data.usage.output_tokens ?? 0) }
        : { reported: false },
    }),
  });
}

/** One HTTP request to the configured provider. Throws AiAttemptError. */
export async function sendProviderRequest(request: TransportRequest): Promise<TransportResult> {
  switch (request.provider) {
    case "gemini": return request.streaming ? geminiStream(request) : geminiGenerate(request);
    case "openai": return openai(request);
    case "anthropic": return anthropic(request);
    case "azure-openai": return azureOpenai(request);
    default:
      throw new AiAttemptError({ errorClass: "unsupported_provider", retryable: false, outcome: "config", detail: `Unknown AI provider "${request.provider.slice(0, 40)}"` });
  }
}

/** Interpret a completed transport result: truncated / blocked / empty. */
export function assessTransportResult(result: TransportResult): AiFailureInfo | null {
  const assessment = assessFinishReason(result.finishReason);
  if (assessment.kind === "blocked") {
    return { errorClass: assessment.errorClass, retryable: false, outcome: "http_error", httpStatus: result.httpStatus, finishReason: result.finishReason ?? undefined, detail: `response blocked by provider (${result.finishReason})` };
  }
  if (assessment.kind === "truncated") {
    return { errorClass: assessment.errorClass, retryable: true, outcome: "truncated_output", httpStatus: result.httpStatus, finishReason: result.finishReason ?? undefined, detail: "response truncated at the output token limit" };
  }
  if (assessment.kind === "unusable") {
    return { errorClass: assessment.errorClass, retryable: true, outcome: "unusable_output", httpStatus: result.httpStatus, finishReason: result.finishReason ?? undefined, detail: `provider finished with ${result.finishReason}` };
  }
  if (!result.text.trim()) {
    return { errorClass: "empty_response", retryable: true, outcome: "unusable_output", httpStatus: result.httpStatus, finishReason: result.finishReason ?? undefined, detail: "provider returned an empty response" };
  }
  return null;
}

// ── Gemini token counting ─────────────────────────────────────────────────────

export interface CountTokensRequest {
  model: string;
  system: string;
  user: string;
  fetchImpl?: typeof fetch;
}

export interface CountTokensResult {
  totalTokens: number;
  reported: boolean;
}

/**
 * Count input tokens for a Gemini request using the provider's countTokens
 * endpoint. Returns the exact token count from the provider. Fails closed
 * (throws) if the count cannot be obtained.
 */
export async function geminiCountTokens(request: CountTokensRequest): Promise<CountTokensResult> {
  const doFetch = request.fetchImpl ?? fetch;
  const apiKey = process.env.GEMINI_API_KEY || "";
  if (!apiKey) {
    throw new Error("GEMINI_API_KEY is not set; cannot count tokens");
  }
  const countUrl = `${GEMINI_BASE}/${encodeURIComponent(request.model)}:countTokens`;
  const response = await doFetch(
    countUrl,
    {
      method: "POST",
      headers: { "content-type": "application/json", "x-goog-api-key": apiKey },
      body: JSON.stringify({
        generateContentRequest: {
          model: request.model.startsWith("models/") ? request.model : `models/${request.model}`,
          systemInstruction: { parts: [{ text: request.system }] },
          contents: [{ role: "user", parts: [{ text: request.user }] }],
        },
      }),
    },
  );
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new Error(`countTokens failed: ${countUrl} HTTP ${response.status} ${body.slice(0, 200)}`);
  }
  const data = await response.json().catch(() => null);
  if (!data || typeof data.totalTokens !== "number" || !Number.isFinite(data.totalTokens)) {
    throw new Error("countTokens response missing totalTokens");
  }
  return { totalTokens: data.totalTokens, reported: true };
}
