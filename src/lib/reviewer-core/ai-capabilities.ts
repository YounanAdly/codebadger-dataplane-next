// src/lib/reviewer-core/ai-capabilities.ts
/**
 * Provider/model resolution and the capability PREFLIGHT.
 *
 * A request that can never succeed (unsupported model id, thinking level the
 * model rejects, malformed credentials, unusable endpoint) must not reach the
 * provider: it would burn an attempt, fail with HTTP 400/404, and — before the
 * classifier existed — be retried. The preflight turns those into a permanent
 * `config` failure with ZERO provider requests.
 *
 * Gemini thinking levels follow Google's published per-model table
 * (ai.google.dev/gemini-api/docs/thinking). Notably Gemini 4 models and
 * gemini-3.8-flash do NOT accept MINIMAL and gemini-3-pro-preview accepts
 * only LOW/HIGH, so the level is chosen from what the model supports instead
 * of being hard-coded. Unknown future models get no thinkingConfig at all
 * (provider default) rather than a guessed value.
 */
import { AiAttemptError } from "./ai-errors.ts";
import { DEFAULT_GEMINI_MODEL } from "./gemini-model.ts";

export type AiPhase = "planning" | "review" | "integration" | "title";

export type ThinkingLevel = "MINIMAL" | "LOW" | "MEDIUM" | "HIGH" | "XHIGH";

export interface ResolvedAiConfig {
  provider: string;
  model: string;
}

type Env = Record<string, string | undefined>;

const SUPPORTED_PROVIDERS = ["gemini", "openai", "anthropic", "azure-openai"] as const;
const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$/;

export function providerConfigured(name: string, env: Env): boolean {
  switch (name) {
    case "gemini": return !!env.GEMINI_API_KEY;
    case "openai": return !!env.OPENAI_API_KEY;
    case "anthropic": return !!env.ANTHROPIC_API_KEY;
    case "azure-openai":
      return !!(env.AZURE_OPENAI_API_KEY && env.AZURE_OPENAI_ENDPOINT && env.AZURE_OPENAI_DEPLOYMENT);
    default: return false;
  }
}

/** Primary provider first, then any other configured one. Only the FIRST is
 *  used — there is no automatic provider fallback (single retry authority). */
export function providerChain(env: Env = process.env): string[] {
  const primary = (env.AI_PROVIDER || "gemini").toLowerCase();
  const configured = SUPPORTED_PROVIDERS.filter((name) => providerConfigured(name, env));
  return [primary, ...configured.filter((name) => name !== primary)].filter((name) => providerConfigured(name, env));
}

export function modelFor(provider: string, env: Env = process.env): string {
  switch (provider) {
    case "gemini": return env.GEMINI_MODEL?.trim() || DEFAULT_GEMINI_MODEL;
    case "openai": return env.OPENAI_MODEL?.trim() || "gpt-4o";
    case "anthropic": return env.ANTHROPIC_MODEL?.trim() || "claude-sonnet-4-5";
    case "azure-openai": return env.AZURE_OPENAI_DEPLOYMENT?.trim() || env.AZURE_OPENAI_MODEL?.trim() || "azure-openai";
    default: return "unknown";
  }
}

function configFailure(errorClass: string, detail: string): AiAttemptError {
  return new AiAttemptError({ errorClass, retryable: false, outcome: "config", detail });
}

/** Resolve the provider+model for the next attempt. Throws a permanent config
 *  failure (zero requests) when no provider is usable. */
export function resolveAiConfig(env: Env = process.env): ResolvedAiConfig {
  const primary = (env.AI_PROVIDER || "gemini").toLowerCase();
  if (!(SUPPORTED_PROVIDERS as readonly string[]).includes(primary)) {
    throw configFailure("unsupported_provider", `AI_PROVIDER "${primary.slice(0, 40)}" is not supported`);
  }
  const chain = providerChain(env);
  if (chain.length === 0) {
    throw configFailure("no_provider_configured", "No AI provider configured — set GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or the Azure OpenAI variables");
  }
  return { provider: chain[0], model: modelFor(chain[0], env) };
}

/** Patterns for models known to be unusable (exact id or trailing `*`). */
function unsupportedModelPatterns(env: Env): string[] {
  return (env.AI_UNSUPPORTED_MODELS || "")
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
}

function matchesPattern(model: string, pattern: string): boolean {
  return pattern.endsWith("*") ? model.startsWith(pattern.slice(0, -1)) : model === pattern;
}

/** Levels the generateContent API accepts for this Gemini model, or null when
 *  the model has no thinking-level control (or is unknown). */
export function geminiThinkingLevels(model: string): readonly ThinkingLevel[] | null {
  const id = model.toLowerCase().replace(/^models\//, "");
  if (/^gemini-4-(neon|hydrogen)/.test(id)) return ["LOW", "MEDIUM", "HIGH", "XHIGH"];
  if (/^gemini-4-/.test(id)) return ["LOW", "MEDIUM", "HIGH"];
  if (/^gemini-3\.8-flash/.test(id)) return ["LOW", "MEDIUM", "HIGH"];
  if (/^gemini-3\.1-pro/.test(id)) return ["LOW", "MEDIUM", "HIGH"];
  if (/^gemini-3-pro/.test(id)) return ["LOW", "HIGH"];
  if (/^gemini-3\.1-flash-lite-image/.test(id)) return ["MINIMAL", "HIGH"];
  if (/^gemini-3(\.\d+)?-flash/.test(id)) return ["MINIMAL", "LOW", "MEDIUM", "HIGH"];
  // Unknown Gemini 3.x text model: only the levels every documented text
  // model accepts.
  if (/^gemini-3/.test(id)) return ["LOW", "HIGH"];
  return null;
}

function preferredLevels(model: string, phase: AiPhase): ThinkingLevel[] {
  const id = model.toLowerCase();
  if (phase === "planning" || phase === "title") return ["MINIMAL", "LOW"];
  if (id.startsWith("gemini-4")) return ["MEDIUM", "LOW"];
  if (id === "gemini-3.6-flash") return ["MINIMAL", "LOW"];
  return ["LOW"];
}

/** The thinking level to send, always one the model supports; null = omit. */
export function chooseThinkingLevel(model: string, phase: AiPhase): ThinkingLevel | null {
  const supported = geminiThinkingLevels(model);
  if (!supported) return null;
  for (const level of preferredLevels(model, phase)) {
    if (supported.includes(level)) return level;
  }
  for (const level of ["LOW", "MEDIUM", "HIGH"] as ThinkingLevel[]) {
    if (supported.includes(level)) return level;
  }
  return supported[0] ?? null;
}

export function maxOutputTokensFor(model: string, phase: AiPhase): number {
  if (phase === "planning") return 8192;
  if (phase === "title") return 4096;
  const id = model.toLowerCase();
  return id.startsWith("gemini-3") || id.startsWith("gemini-4") ? 32768 : 8192;
}

/**
 * Gemini generation config per phase. Thinking tokens count toward
 * maxOutputTokens, so every budget keeps headroom for reasoning.
 */
export function generationConfigFor(model: string, phase: AiPhase | undefined): Record<string, unknown> {
  const effective: AiPhase = phase ?? "review";
  const level = chooseThinkingLevel(model, effective);
  const config: Record<string, unknown> = {
    temperature: effective === "title" ? 0.2 : 0.1,
    maxOutputTokens: maxOutputTokensFor(model, effective),
  };
  if (level) config.thinkingConfig = { thinkingLevel: level };
  if (effective !== "title") config.responseMimeType = "application/json";
  return config;
}

/**
 * Throws a permanent `config` failure when the request cannot possibly
 * succeed. Called AFTER the CP attempt record exists and BEFORE any provider
 * traffic, so the timeline shows the failure while the provider sees nothing.
 */
export function preflightAiRequest(config: ResolvedAiConfig, phase: AiPhase, env: Env = process.env): void {
  const model = config.model;
  if (!MODEL_ID.test(model)) {
    throw configFailure("unsupported_model", "configured model id is malformed");
  }
  const lowered = model.toLowerCase();
  if (unsupportedModelPatterns(env).some((pattern) => matchesPattern(lowered, pattern))) {
    throw configFailure("unsupported_model", `model "${model.slice(0, 60)}" is listed in AI_UNSUPPORTED_MODELS`);
  }

  const keyName = {
    gemini: "GEMINI_API_KEY",
    openai: "OPENAI_API_KEY",
    anthropic: "ANTHROPIC_API_KEY",
    "azure-openai": "AZURE_OPENAI_API_KEY",
  }[config.provider];
  if (keyName) {
    const key = env[keyName] ?? "";
    // Whitespace/control characters make fetch throw on the header itself —
    // a deterministic failure that would otherwise look like a network error.
    if (!key || /[\s\u0000-\u001f\u007f]/.test(key)) {
      throw configFailure("invalid_credentials_format", `${keyName} is empty or contains whitespace/control characters`);
    }
  }

  if (config.provider === "azure-openai") {
    let endpoint: URL;
    try { endpoint = new URL(env.AZURE_OPENAI_ENDPOINT || ""); } catch {
      throw configFailure("invalid_endpoint", "AZURE_OPENAI_ENDPOINT is not a valid URL");
    }
    if (endpoint.protocol !== "https:") throw configFailure("invalid_endpoint", "AZURE_OPENAI_ENDPOINT must use https");
    if (!/^[A-Za-z0-9._-]+$/.test(env.AZURE_OPENAI_DEPLOYMENT || "")) {
      throw configFailure("unsupported_model", "AZURE_OPENAI_DEPLOYMENT contains invalid characters");
    }
  }

  if (config.provider === "gemini") {
    if (!/^(models\/)?gemini-/i.test(model)) {
      throw configFailure("unsupported_model", `Gemini model "${model.slice(0, 60)}" is not a Gemini model id`);
    }
    // The generation config is derived from the capability table, so it is
    // valid by construction; verify it explicitly so a future table edit
    // cannot silently reintroduce a deterministic HTTP 400.
    const generation = generationConfigFor(model, phase);
    const thinking = generation.thinkingConfig as { thinkingLevel?: string } | undefined;
    const supported = geminiThinkingLevels(model);
    if (thinking?.thinkingLevel && (!supported || !supported.includes(thinking.thinkingLevel as ThinkingLevel))) {
      throw configFailure("unsupported_thinking_level", `thinking level ${thinking.thinkingLevel} is not supported by ${model.slice(0, 60)}`);
    }
    const maxTokens = Number(generation.maxOutputTokens);
    if (!Number.isInteger(maxTokens) || maxTokens < 1 || maxTokens > 65_536) {
      throw configFailure("invalid_generation_config", "maxOutputTokens is out of range");
    }
  }
}
