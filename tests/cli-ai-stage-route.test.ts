// tests/cli-ai-stage-route.test.ts
// Signed-request tests for the Data Plane CLI AI-stage route.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { POST } from "../src/app/api/cli-ai-stage/route.ts";

const PROJECT_ID = "proj-route-test";
const WEBHOOK_SECRET = "route-test-signing-secret";
const ORIGINAL_ENV = {
  PROJECT_ID: process.env.PROJECT_ID,
  WEBHOOK_SECRET: process.env.WEBHOOK_SECRET,
  AI_PROVIDER: process.env.AI_PROVIDER,
  AI_CONFIG_REVISION: process.env.AI_CONFIG_REVISION,
  OPENAI_API_KEY: process.env.OPENAI_API_KEY,
  OPENAI_MODEL: process.env.OPENAI_MODEL,
  GEMINI_API_KEY: process.env.GEMINI_API_KEY,
  GEMINI_MODEL: process.env.GEMINI_MODEL,
  ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
  AZURE_OPENAI_API_KEY: process.env.AZURE_OPENAI_API_KEY,
  AZURE_OPENAI_ENDPOINT: process.env.AZURE_OPENAI_ENDPOINT,
  AZURE_OPENAI_DEPLOYMENT: process.env.AZURE_OPENAI_DEPLOYMENT,
};
const ORIGINAL_FETCH = globalThis.fetch;

function restoreEnv(t: { after: (fn: () => void) => void }) {
  for (const key of ["AI_PROVIDER", "AI_CONFIG_REVISION", "OPENAI_API_KEY", "OPENAI_MODEL", "GEMINI_API_KEY", "GEMINI_MODEL", "ANTHROPIC_API_KEY", "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_DEPLOYMENT"]) {
    delete process.env[key];
  }
  process.env.PROJECT_ID = PROJECT_ID;
  process.env.WEBHOOK_SECRET = WEBHOOK_SECRET;
  process.env.AI_PROVIDER = "openai";
  process.env.AI_CONFIG_REVISION = "2";
  process.env.OPENAI_API_KEY = "fake-provider-key";
  process.env.OPENAI_MODEL = "gpt-route-test";
  globalThis.fetch = ORIGINAL_FETCH;
  t.after(() => {
    for (const [key, value] of Object.entries(ORIGINAL_ENV)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    globalThis.fetch = ORIGINAL_FETCH;
  });
}

function signedRequest(body: unknown, { label = "cli-ai-stage", secret = WEBHOOK_SECRET, projectId = PROJECT_ID, now = Date.now() } = {}) {
  const text = JSON.stringify(body);
  const timestamp = String(Math.floor(now / 1000));
  const digest = createHash("sha256").update(text).digest("hex");
  const signature = createHmac("sha256", secret).update(`${label}:${projectId}:${timestamp}:${digest}`).digest("hex");
  return new Request("http://dataplane.test/api/cli-ai-stage", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-project-id": projectId,
      "x-codebadger-timestamp": timestamp,
      "x-codebadger-signature": signature,
    },
    body: text,
  });
}

function mockProvider(t: { after: (fn: () => void) => void }) {
  const calls: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
  globalThis.fetch = (async (url: string, init?: RequestInit) => {
    calls.push({ url: String(url), headers: (init?.headers ?? {}) as Record<string, string>, body: String(init?.body ?? "") });
    return new Response(JSON.stringify({
      choices: [{ message: { content: "{\"findings\":[],\"summary\":\"ok\"}" }, finish_reason: "stop" }],
      usage: { prompt_tokens: 10, completion_tokens: 4, total_tokens: 14 },
    }), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
  return calls;
}

const stageBody = {
  stageId: "ai:architecture",
  stageType: "architecture",
  system: "analyze the repository",
  user: "SOURCE_MARKER_ARCH",
  consent: true,
  configRevision: 2,
  expectedProvider: "openai",
  expectedModel: "gpt-route-test",
};

test("a valid signed stage runs once and returns only safe metadata", async (t) => {
  restoreEnv(t);
  const calls = mockProvider(t);
  const response = await POST(signedRequest(stageBody));
  assert.equal(response.status, 200);
  const data = await response.json() as Record<string, unknown>;
  assert.equal(data.provider, "openai");
  assert.equal(data.model, "gpt-route-test");
  assert.equal(data.configRevision, 2);
  assert.deepEqual(data.usage, { reported: true, promptTokens: 10, outputTokens: 4, totalTokens: 14 });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers.authorization, "Bearer fake-provider-key");
  const text = JSON.stringify(data);
  assert.ok(!text.includes("fake-provider-key"), "the provider credential never leaves the Data Plane");
  assert.ok(!text.includes("SOURCE_MARKER_ARCH"), "the prompt is not echoed");
});

test("a local-review signature or a bad signature cannot authorize a stage", async (t) => {
  restoreEnv(t);
  const calls = mockProvider(t);
  const wrongLabel = await POST(signedRequest(stageBody, { label: "local-review" }));
  assert.equal(wrongLabel.status, 401);
  const wrongSecret = await POST(signedRequest(stageBody, { secret: "other-secret" }));
  assert.equal(wrongSecret.status, 401);
  const wrongProject = await POST(signedRequest(stageBody, { projectId: "other-project" }));
  assert.equal(wrongProject.status, 401);
  assert.equal(calls.length, 0, "no provider call for an unauthorized request");
});

test("a stale configuration revision fails closed with safe effective metadata", async (t) => {
  restoreEnv(t);
  const calls = mockProvider(t);
  const response = await POST(signedRequest({ ...stageBody, configRevision: 1 }));
  assert.equal(response.status, 409);
  const data = await response.json() as Record<string, unknown>;
  assert.equal(data.errorCode, "config_stale");
  assert.deepEqual(data.effective, { provider: "openai", model: "gpt-route-test", revision: 2, ready: true });
  assert.equal(calls.length, 0, "no provider call on drift");
  assert.ok(!JSON.stringify(data).includes("fake-provider-key"));
});

test("provider or model drift fails closed before any provider request", async (t) => {
  restoreEnv(t);
  const calls = mockProvider(t);
  const providerDrift = await POST(signedRequest({ ...stageBody, expectedProvider: "gemini" }));
  assert.equal(providerDrift.status, 409);
  assert.equal((await providerDrift.json() as Record<string, unknown>).errorCode, "config_stale");
  const modelDrift = await POST(signedRequest({ ...stageBody, expectedModel: "other-model" }));
  assert.equal(modelDrift.status, 409);
  assert.equal((await modelDrift.json() as Record<string, unknown>).errorCode, "config_stale");
  assert.equal(calls.length, 0);
});

test("the signed probe reports effective readiness without a provider call", async (t) => {
  restoreEnv(t);
  const calls = mockProvider(t);
  const response = await POST(signedRequest({ probe: true }));
  assert.equal(response.status, 200);
  const data = await response.json() as Record<string, unknown>;
  assert.deepEqual(data.effective, { provider: "openai", model: "gpt-route-test", revision: 2, ready: true });
  assert.equal(calls.length, 0);
  assert.ok(!JSON.stringify(data).includes("fake-provider-key"));
});

test("a missing primary credential is not ready and runs no provider request", async (t) => {
  restoreEnv(t);
  delete process.env.OPENAI_API_KEY;
  const calls = mockProvider(t);
  const response = await POST(signedRequest(stageBody));
  assert.equal(response.status, 400);
  const data = await response.json() as Record<string, unknown>;
  assert.equal(data.errorCode, "configured_provider_unavailable");
  assert.equal(calls.length, 0);
});
