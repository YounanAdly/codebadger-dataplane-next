// src/app/api/cli-ai-stage/route.ts
/**
 * Runs ONE AI stage for a local Codrevia CLI scan with this project's
 * configured provider and model.
 *
 * Caller: the Codrevia Control Plane only. A signed request is required, so a
 * CLI, browser session, or another project cannot reach the provider through
 * this route. The CLI never sees the provider credential.
 *
 * A signed body `{ "probe": true }` returns only the safe effective
 * configuration (provider/model/revision/ready) — no credential and no AI call.
 */
import {
  CLI_AI_STAGE_MAX_BODY_BYTES, CLI_AI_STAGE_LABEL, CliAiStageConfigError,
  effectiveAiConfig, executeCliAiStage, validateCliAiStageInput,
} from "../../../lib/cli-ai-stage.ts";
import { verifyLocalReviewSignature } from "../../../lib/local-review-auth.ts";
import { localReviewFailure } from "../../../lib/reviewer-core/provider-errors.ts";
import { AiAttemptError } from "../../../lib/reviewer-core/ai-errors.ts";

export const runtime = "nodejs";
export const maxDuration = 200;

const json = (data: unknown, status = 200) => Response.json(data, { status, headers: { "Cache-Control": "no-store" } });

export async function POST(request: Request) {
  const reader = request.body?.getReader();
  if (!reader) return json({ error: "Body required." }, 400);

  let body: string;
  try {
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      // Read the cap while streaming: a missing Content-Length cannot bypass it.
      if (bytes > CLI_AI_STAGE_MAX_BODY_BYTES) {
        await reader.cancel();
        return json({ error: "Payload too large." }, 413);
      }
      chunks.push(value);
    }
    body = Buffer.concat(chunks).toString("utf8");
  } finally {
    reader.releaseLock();
  }

  if (!verifyLocalReviewSignature({
    body,
    projectId: request.headers.get("x-project-id"),
    timestamp: request.headers.get("x-codebadger-timestamp"),
    signature: request.headers.get("x-codebadger-signature"),
    expectedProjectId: process.env.PROJECT_ID,
    secret: process.env.WEBHOOK_SECRET,
    label: CLI_AI_STAGE_LABEL,
  })) {
    return json({ error: "Unauthorized" }, 401);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return json({ error: "Invalid JSON body." }, 400);
  }

  // Signed readiness probe: safe effective metadata only.
  if (parsed && typeof parsed === "object" && (parsed as Record<string, unknown>).probe === true) {
    return json({
      effective: effectiveAiConfig(process.env),
      capabilities: { serverSideAi: true, stageTypes: ["architecture", "module", "investigation", "reconciliation"] },
    });
  }

  const validated = validateCliAiStageInput(parsed);
  if ("reason" in validated) return json({ error: validated.reason }, 400);

  try {
    const result = await executeCliAiStage(validated.input);
    return json({
      stageId: validated.input.stageId,
      text: result.text,
      provider: result.provider,
      model: result.model,
      usage: result.usage,
      finishReason: result.finishReason,
      modelVersion: result.modelVersion,
      configRevision: result.configRevision,
    });
  } catch (error) {
    if (error instanceof CliAiStageConfigError) {
      // Drift detected before any provider request. Safe metadata only.
      return json({
        error: "The dashboard AI configuration has not propagated to this deployment.",
        errorCode: "config_stale",
        reason: error.reason,
        effective: error.effective,
      }, 409);
    }
    if (error instanceof AiAttemptError && error.info.outcome === "config") {
      // Unusable provider/model/credential: a configuration error, not an outage.
      return json({
        error: "The project's AI configuration is not usable on this deployment.",
        errorCode: error.info.errorClass,
      }, 400);
    }
    const failure = localReviewFailure(error);
    // Diagnostics: HTTP status + a sanitized, truncated provider error message.
    // Never log the prompt, source, credential, or full request body.
    const safeDetail = error instanceof Error ? error.message.slice(0, 500) : "unknown error";
    console.error("[cli-ai-stage] failed", failure.body.errorCode, "status=" + failure.status, "detail=" + safeDetail);
    return json(failure.body, failure.status);
  }
}
