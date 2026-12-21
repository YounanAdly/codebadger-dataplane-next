// src/lib/cli-ai-stage.ts
/**
 * One project-configured AI stage for a local CLI scan.
 *
 * The Control Plane signs the request; this module resolves the provider and
 * model from THIS deployment's project configuration (AI_PROVIDER + the key
 * and model variables provisioned for the project, plus AI_CONFIG_REVISION).
 * The CLI therefore never chooses a provider and never holds a credential.
 *
 * Fail closed on configuration drift: the signed request carries the expected
 * revision/provider/model. This module compares them with its OWN effective
 * configuration BEFORE any provider traffic. A mismatch returns a classified
 * `config_stale` error with safe effective metadata and makes zero provider
 * requests. There is no silent provider fallback: the configured primary
 * provider must itself be ready.
 *
 * Hard rules, same as the review pipeline:
 * - one transport call per invocation: no retry, no provider fallback;
 * - the credential is read here and never leaves this process;
 * - the prompt and the model output are not logged;
 * - provider-reported usage is returned as-is (never estimated).
 */
import { resolveAiConfig, preflightAiRequest, providerConfigured, modelFor, type ResolvedAiConfig } from "./reviewer-core/ai-capabilities.ts";
import { assessTransportResult, geminiCountTokens, sendProviderRequest } from "./reviewer-core/provider-transport.ts";
import { acquireRpmSlot, configureRpm } from "./security-tools/gemini-rpm-limiter.ts";
import { AiAttemptError } from "./reviewer-core/ai-errors.ts";
import type { AiUsage } from "./reviewer-core/ai-store.ts";

export const CLI_AI_STAGE_LABEL = "cli-ai-stage";
export const CLI_AI_COUNT_STAGE_ID = "ai:token-count";
export const CLI_AI_STAGE_MAX_BODY_BYTES = 400_000;
export const CLI_AI_STAGE_MAX_SYSTEM_CHARS = 20_000;
export const CLI_AI_STAGE_MAX_USER_CHARS = 300_000;
export const CLI_AI_STAGE_TIMEOUT_MS = 180_000;

const SUPPORTED_PROVIDERS = ["gemini", "openai", "anthropic", "azure-openai"] as const;

export type CliAiStageType = "architecture" | "module" | "investigation" | "reconciliation";

export interface CliAiStageInput {
  stageId: string;
  stageType: CliAiStageType;
  system: string;
  user: string;
  consent: boolean;
  /** Configuration the Control Plane expects this deployment to run. */
  configRevision?: number;
  expectedProvider?: string;
  expectedModel?: string;
}

export interface CliAiStageResult {
  text: string;
  provider: string;
  model: string;
  usage: AiUsage;
  finishReason: string | null;
  /** Provider-declared model version when the provider reports one. */
  modelVersion: string | null;
  /** Effective configuration revision confirmed for this execution. */
  configRevision: number;
}

/** Safe metadata about the configuration this deployment is actually running. */
export interface EffectiveAiConfig {
  provider: string;
  model: string;
  revision: number;
  ready: boolean;
}

/** Thrown when the expected configuration does not match this deployment. */
export class CliAiStageConfigError extends Error {
  readonly effective: EffectiveAiConfig;
  readonly reason: string;
  constructor(effective: EffectiveAiConfig, reason: string) {
    super("AI configuration has not propagated to this deployment.");
    this.name = "CliAiStageConfigError";
    this.effective = effective;
    this.reason = reason;
  }
}

function parseRevision(value: string | undefined): number {
  if (!value) return 0;
  const parsed = Number(value.trim());
  return Number.isInteger(parsed) && parsed >= 0 ? parsed : 0;
}

/**
 * Resolve the effective configuration from this deployment's environment.
 * Never returns a credential; only provider/model/revision/readiness.
 */
export function effectiveAiConfig(env: Record<string, string | undefined> = process.env): EffectiveAiConfig {
  const primary = (env.AI_PROVIDER || "gemini").toLowerCase();
  const supported = (SUPPORTED_PROVIDERS as readonly string[]).includes(primary);
  const ready = supported && providerConfigured(primary, env);
  return {
    provider: primary,
    model: modelFor(primary, env),
    revision: parseRevision(env.AI_CONFIG_REVISION),
    ready,
  };
}

const STAGE_TYPES: readonly string[] = ["architecture", "module", "investigation", "reconciliation"];
const STAGE_ID = /^ai:[A-Za-z0-9._-]{1,80}$/;

/** Validate an untrusted CLI stage payload. Returns a reason when invalid. */
export function validateCliAiStageInput(value: unknown): { input: CliAiStageInput } | { reason: string } {
  if (!value || typeof value !== "object") return { reason: "Invalid stage payload." };
  const body = value as Record<string, unknown>;
  if (typeof body.stageId !== "string" || !STAGE_ID.test(body.stageId)) return { reason: "Invalid stage id." };
  if (typeof body.stageType !== "string" || !STAGE_TYPES.includes(body.stageType)) return { reason: "Invalid stage type." };
  if (body.consent !== true) return { reason: "AI stage requires explicit consent." };
  if (typeof body.system !== "string" || !body.system.trim()) return { reason: "Missing stage instructions." };
  if (typeof body.user !== "string" || !body.user.trim()) return { reason: "Missing stage context." };
  if (body.system.length > CLI_AI_STAGE_MAX_SYSTEM_CHARS) return { reason: "Stage instructions are too large." };
  if (body.user.length > CLI_AI_STAGE_MAX_USER_CHARS) return { reason: "Stage context is too large." };

  let configRevision: number | undefined;
  if (body.configRevision !== undefined) {
    if (typeof body.configRevision !== "number" || !Number.isInteger(body.configRevision) || body.configRevision < 0 || body.configRevision > 1_000_000_000) {
      return { reason: "Invalid configuration revision." };
    }
    configRevision = body.configRevision;
  }
  let expectedProvider: string | undefined;
  if (body.expectedProvider !== undefined) {
    if (typeof body.expectedProvider !== "string" || !body.expectedProvider.trim() || body.expectedProvider.length > 40) {
      return { reason: "Invalid expected provider." };
    }
    expectedProvider = body.expectedProvider.trim();
  }
  let expectedModel: string | undefined;
  if (body.expectedModel !== undefined) {
    if (typeof body.expectedModel !== "string" || !body.expectedModel.trim() || body.expectedModel.length > 160) {
      return { reason: "Invalid expected model." };
    }
    expectedModel = body.expectedModel.trim();
  }
  return {
    input: {
      stageId: body.stageId,
      stageType: body.stageType as CliAiStageType,
      system: body.system,
      user: body.user,
      consent: true,
      ...(configRevision !== undefined ? { configRevision } : {}),
      ...(expectedProvider !== undefined ? { expectedProvider } : {}),
      ...(expectedModel !== undefined ? { expectedModel } : {}),
    },
  };
}

export interface CliAiStageOptions {
  /** Test seam only. Provider credentials always come from the process env,
   *  exactly as the review pipeline resolves them. */
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/**
 * Resolve the project's provider and run exactly one request.
 * Throws CliAiStageConfigError for configuration drift (no provider request),
 * and AiAttemptError for config and provider failures (classified upstream).
 */
export async function executeCliAiStage(
  input: CliAiStageInput,
  options: CliAiStageOptions = {},
): Promise<CliAiStageResult> {
  const effective = effectiveAiConfig(process.env);

  // Fail closed on drift BEFORE any provider traffic.
  if (input.configRevision !== undefined && input.configRevision !== effective.revision) {
    throw new CliAiStageConfigError(effective, "revision_mismatch");
  }
  if (input.expectedProvider !== undefined && input.expectedProvider !== effective.provider) {
    throw new CliAiStageConfigError(effective, "provider_mismatch");
  }
  if (input.expectedModel !== undefined && input.expectedModel !== effective.model) {
    throw new CliAiStageConfigError(effective, "model_mismatch");
  }

  // The configured primary provider must be usable — no silent fallback.
  if (!effective.ready) {
    throw new AiAttemptError({ errorClass: "configured_provider_unavailable", retryable: false, outcome: "config", detail: `configured provider ${effective.provider.slice(0, 40)} is not ready` });
  }

  // Configure RPM limiter from env (0 disables).
  try { configureRpm(Math.max(0, Math.floor(Number(process.env.GEMINI_RPM) || 0))); } catch { configureRpm(0); }

  // Provider and model come from THIS project deployment's configuration.
  const config: ResolvedAiConfig = resolveAiConfig(process.env);
  if (config.provider !== effective.provider) {
    // Never execute on a different provider than the dashboard selected.
    throw new AiAttemptError({ errorClass: "configured_provider_unavailable", retryable: false, outcome: "config", detail: "configured primary provider is not ready" });
  }
  // Reject an unusable model/credential before any provider traffic.
  preflightAiRequest(config, "review", process.env);

  // Exact provider-side token counting for the CLI server-side transport.
  // The counted content is exactly the content generation would receive.
  if (input.stageId === CLI_AI_COUNT_STAGE_ID) {
    if (config.provider !== "gemini") {
      throw new AiAttemptError({ errorClass: "configured_provider_unavailable", retryable: false, outcome: "config", detail: "configured provider does not support exact token counting" });
    }
    await acquireRpmSlot();
    const counted = await geminiCountTokens({ model: config.model, system: input.system, user: input.user, fetchImpl: options.fetchImpl });
    if (!Number.isInteger(counted.totalTokens) || counted.totalTokens < 0) {
      throw new AiAttemptError({ errorClass: "provider_error", retryable: false, outcome: "other", detail: "countTokens returned an invalid token count" });
    }
    return {
      text: JSON.stringify({ totalTokens: counted.totalTokens }),
      provider: config.provider,
      model: config.model,
      usage: { reported: true, promptTokens: counted.totalTokens, outputTokens: 0, thoughtsTokens: 0, totalTokens: counted.totalTokens },
      finishReason: "STOP",
      modelVersion: null,
      configRevision: effective.revision,
    };
  }

  await acquireRpmSlot();
  const result = await sendProviderRequest({
    provider: config.provider,
    model: config.model,
    system: input.system,
    user: input.user,
    phase: "review",
    signal: AbortSignal.timeout(options.timeoutMs ?? CLI_AI_STAGE_TIMEOUT_MS),
    idleTimeoutMs: 60_000,
    streaming: false,
    fetchImpl: options.fetchImpl,
  });

  const failure = assessTransportResult(result);
  if (failure) {
    throw new AiAttemptError(failure);
  }

  return {
    text: result.text,
    provider: config.provider,
    model: config.model,
    usage: result.usage,
    finishReason: result.finishReason,
    modelVersion: result.modelVersion ?? null,
    configRevision: effective.revision,
  };
}
