// tests/cli-ai-stage.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { CliAiStageConfigError, effectiveAiConfig, executeCliAiStage, validateCliAiStageInput } from "../src/lib/cli-ai-stage.ts";

const stage = { stageId: "ai:architecture", stageType: "architecture" as const, system: "review it", user: "code here", consent: true };
const KEYS = ["AI_PROVIDER", "OPENAI_API_KEY", "OPENAI_MODEL", "GEMINI_API_KEY", "GEMINI_MODEL", "ANTHROPIC_API_KEY", "ANTHROPIC_MODEL", "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_DEPLOYMENT", "AZURE_OPENAI_MODEL", "AI_CONFIG_REVISION"];

/** The provider transports read the process env, as in production. */
function withEnv(t: { after: (fn: () => void) => void }, values: Record<string, string>) {
  const saved = Object.fromEntries(KEYS.map((key) => [key, process.env[key]]));
  for (const key of KEYS) delete process.env[key];
  Object.assign(process.env, values);
  t.after(() => {
    for (const key of KEYS) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  });
}

test("the project's configured provider and model run the stage", async (t) => {
  withEnv(t, { AI_PROVIDER: "openai", OPENAI_API_KEY: "unit-test-key", OPENAI_MODEL: "gpt-test" });
  const seen: { url?: string; body?: string; auth?: string } = {};
  const fetchImpl = (async (url: string, init: RequestInit) => {
    seen.url = String(url);
    seen.body = String(init.body);
    seen.auth = (init.headers as Record<string, string>).authorization;
    return new Response(JSON.stringify({
      choices: [{ message: { content: "{\"findings\":[]}" }, finish_reason: "stop" }],
      usage: { prompt_tokens: 11, completion_tokens: 5, total_tokens: 16 },
    }), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;

  const result = await executeCliAiStage(stage, { fetchImpl });

  assert.equal(result.provider, "openai");
  assert.equal(result.model, "gpt-test");
  assert.equal(result.text, "{\"findings\":[]}");
  assert.deepEqual(result.usage, { reported: true, promptTokens: 11, outputTokens: 5, totalTokens: 16 });
  assert.match(seen.url ?? "", /api\.openai\.com/);
  assert.equal(JSON.parse(String(seen.body)).model, "gpt-test");
  assert.equal(seen.auth, "Bearer unit-test-key");
});

test("the dashboard selection decides the provider, not the CLI", async (t) => {
  // Both providers are configured; AI_PROVIDER decides which one is used.
  withEnv(t, { AI_PROVIDER: "anthropic", ANTHROPIC_API_KEY: "a-key", ANTHROPIC_MODEL: "claude-test", OPENAI_API_KEY: "o-key", OPENAI_MODEL: "gpt-test" });
  const seen: string[] = [];
  const fetchImpl = (async (url: string) => {
    seen.push(String(url));
    return new Response(JSON.stringify({ content: [{ type: "text", text: "{\"findings\":[]}" }], stop_reason: "end_turn" }), {
      status: 200, headers: { "content-type": "application/json" },
    });
  }) as unknown as typeof fetch;

  const result = await executeCliAiStage(stage, { fetchImpl });
  assert.equal(result.provider, "anthropic");
  assert.equal(result.model, "claude-test");
  assert.match(seen[0] ?? "", /api\.anthropic\.com/);
});

test("a provider failure is classified and carries no prompt text", async (t) => {
  withEnv(t, { AI_PROVIDER: "openai", OPENAI_API_KEY: "k" });
  const fetchImpl = (async () => new Response(JSON.stringify({ error: { message: "quota" } }), {
    status: 429, headers: { "content-type": "application/json" },
  })) as unknown as typeof fetch;
  await assert.rejects(
    executeCliAiStage(stage, { fetchImpl }),
    (error: { info?: { errorClass?: string; detail?: string } }) => {
      assert.ok(error.info?.errorClass, "a safe error class is attached");
      assert.doesNotMatch(String(error.info?.detail ?? ""), /code here/);
      return true;
    },
  );
});

test("missing credentials fail before any provider request", async (t) => {
  withEnv(t, { AI_PROVIDER: "anthropic" });
  let called = false;
  const fetchImpl = (async () => { called = true; return new Response("{}"); }) as unknown as typeof fetch;
  await assert.rejects(
    executeCliAiStage(stage, { fetchImpl }),
    (error: { info?: { errorClass?: string } }) => {
      assert.equal(error.info?.errorClass, "configured_provider_unavailable");
      return true;
    },
  );
  assert.equal(called, false, "no provider traffic without a usable credential");
});

test("stage payloads are validated and require consent", () => {
  assert.ok("input" in validateCliAiStageInput(stage));
  assert.equal("reason" in validateCliAiStageInput({ ...stage, consent: false }), true);
  assert.equal("reason" in validateCliAiStageInput({ ...stage, stageId: "../../etc/passwd" }), true);
  // Context follow-up stage ids use a hyphen, not a colon, so they match the pattern.
  assert.ok("input" in validateCliAiStageInput({ ...stage, stageId: "ai:ai-module-4-context", stageType: "module" }));
  assert.equal("reason" in validateCliAiStageInput({ ...stage, stageType: "planning" }), true);
  // reconciliation is a supported stage type (cross-batch analysis).
  const reconStage = { stageId: "ai:reconciliation", stageType: "reconciliation" as const, system: "review it", user: "code here", consent: true };
  assert.ok("input" in validateCliAiStageInput(reconStage));
  assert.equal("reason" in validateCliAiStageInput({ ...stage, system: "" }), true);
  assert.equal("reason" in validateCliAiStageInput({ ...stage, user: "x".repeat(300_001) }), true);
  assert.equal("reason" in validateCliAiStageInput(null), true);
  // Configuration identity fields are validated and kept.
  const withConfig = validateCliAiStageInput({ ...stage, configRevision: 3, expectedProvider: "openai", expectedModel: "gpt-4o" });
  assert.ok("input" in withConfig);
  if ("input" in withConfig) {
    assert.equal(withConfig.input.configRevision, 3);
    assert.equal(withConfig.input.expectedProvider, "openai");
    assert.equal(withConfig.input.expectedModel, "gpt-4o");
  }
  assert.ok("reason" in validateCliAiStageInput({ ...stage, configRevision: -1 }));
  assert.ok("reason" in validateCliAiStageInput({ ...stage, expectedProvider: "" }));
});

test("a stale configuration revision is rejected before any provider request", async (t) => {
  withEnv(t, { AI_PROVIDER: "openai", OPENAI_API_KEY: "k", OPENAI_MODEL: "gpt-test", AI_CONFIG_REVISION: "5" });
  let called = false;
  const fetchImpl = (async () => { called = true; return new Response("{}"); }) as unknown as typeof fetch;
  await assert.rejects(
    executeCliAiStage({ ...stage, configRevision: 4, expectedProvider: "openai", expectedModel: "gpt-test" }, { fetchImpl }),
    (error: unknown) => {
      assert.ok(error instanceof CliAiStageConfigError);
      assert.equal(error.reason, "revision_mismatch");
      assert.equal(error.effective.revision, 5);
      assert.equal(error.effective.provider, "openai");
      assert.equal(error.effective.model, "gpt-test");
      return true;
    },
  );
  assert.equal(called, false, "no provider traffic on configuration drift");
});

test("provider and model drift are rejected before any provider request", async (t) => {
  withEnv(t, { AI_PROVIDER: "openai", OPENAI_API_KEY: "k", OPENAI_MODEL: "gpt-test", AI_CONFIG_REVISION: "5" });
  let called = false;
  const fetchImpl = (async () => { called = true; return new Response("{}"); }) as unknown as typeof fetch;
  await assert.rejects(
    executeCliAiStage({ ...stage, configRevision: 5, expectedProvider: "gemini", expectedModel: "gpt-test" }, { fetchImpl }),
    (error: unknown) => error instanceof CliAiStageConfigError && error.reason === "provider_mismatch",
  );
  await assert.rejects(
    executeCliAiStage({ ...stage, configRevision: 5, expectedProvider: "openai", expectedModel: "other-model" }, { fetchImpl }),
    (error: unknown) => error instanceof CliAiStageConfigError && error.reason === "model_mismatch",
  );
  assert.equal(called, false);
});

test("a configured primary provider is never silently replaced by another provider", async (t) => {
  // OpenAI is selected but only Gemini has a key: the stage must fail, not fall back.
  withEnv(t, { AI_PROVIDER: "openai", GEMINI_API_KEY: "g-key", GEMINI_MODEL: "gemini-test" });
  let called = false;
  const fetchImpl = (async () => { called = true; return new Response("{}"); }) as unknown as typeof fetch;
  const effective = effectiveAiConfig(process.env);
  assert.equal(effective.provider, "openai");
  assert.equal(effective.ready, false);
  await assert.rejects(
    executeCliAiStage(stage, { fetchImpl }),
    (error: { info?: { errorClass?: string } }) => error.info?.errorClass === "configured_provider_unavailable",
  );
  assert.equal(called, false);
});

test("every supported provider executes against its own request shape", async (t) => {
  const cases = [
    {
      provider: "gemini",
      env: { AI_PROVIDER: "gemini", GEMINI_API_KEY: "g-key", GEMINI_MODEL: "gemini-test" },
      url: /generativelanguage\.googleapis\.com.*gemini-test:generateContent/,
      body: { candidates: [{ content: { parts: [{ text: "{\"findings\":[]}" }] }, finishReason: "STOP" }], usageMetadata: { promptTokenCount: 7, candidatesTokenCount: 2, totalTokenCount: 9 } },
      expectedUsage: { reported: true, promptTokens: 7, outputTokens: 2, thoughtsTokens: null, totalTokens: 9 },
    },
    {
      provider: "openai",
      env: { AI_PROVIDER: "openai", OPENAI_API_KEY: "o-key", OPENAI_MODEL: "gpt-test" },
      url: /api\.openai\.com\/v1\/chat\/completions/,
      body: { choices: [{ message: { content: "{\"findings\":[]}" }, finish_reason: "stop" }], usage: { prompt_tokens: 4, completion_tokens: 1, total_tokens: 5 } },
      expectedUsage: { reported: true, promptTokens: 4, outputTokens: 1, totalTokens: 5 },
    },
    {
      provider: "anthropic",
      env: { AI_PROVIDER: "anthropic", ANTHROPIC_API_KEY: "a-key", ANTHROPIC_MODEL: "claude-test" },
      url: /api\.anthropic\.com\/v1\/messages/,
      body: { content: [{ type: "text", text: "{\"findings\":[]}" }], stop_reason: "end_turn", usage: { input_tokens: 5, output_tokens: 3 } },
      expectedUsage: { reported: true, promptTokens: 5, outputTokens: 3, totalTokens: 8 },
    },
    {
      provider: "azure-openai",
      env: { AI_PROVIDER: "azure-openai", AZURE_OPENAI_API_KEY: "az-key", AZURE_OPENAI_ENDPOINT: "https://azure.example.invalid", AZURE_OPENAI_DEPLOYMENT: "dep-test" },
      url: /azure\.example\.invalid\/openai\/deployments\/dep-test\/chat\/completions/,
      body: { choices: [{ message: { content: "{\"findings\":[]}" }, finish_reason: "stop" }] },
      expectedUsage: { reported: false },
    },
  ];
  for (const entry of cases) {
    withEnv(t, entry.env);
    const seen: string[] = [];
    const fetchImpl = (async (url: string) => {
      seen.push(String(url));
      return new Response(JSON.stringify(entry.body), { status: 200, headers: { "content-type": "application/json" } });
    }) as unknown as typeof fetch;
    const result = await executeCliAiStage({ ...stage, configRevision: 0, expectedProvider: entry.provider }, { fetchImpl });
    assert.equal(result.provider, entry.provider);
    assert.match(seen[0] ?? "", entry.url, `${entry.provider} endpoint`);
    assert.deepEqual(result.usage, entry.expectedUsage, `${entry.provider} usage is reported as received`);
  }
});

test("exact input counting uses Gemini countTokens without generating", async (t) => {
  withEnv(t, { AI_PROVIDER: "gemini", GEMINI_API_KEY: "g-key", GEMINI_MODEL: "gemini-test" });
  const seen: Array<{ url: string; body: string }> = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    seen.push({ url: String(url), body: String(init?.body ?? "") });
    return new Response(JSON.stringify({ totalTokens: 123 }), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
  const result = await executeCliAiStage({
    stageId: "ai:token-count",
    stageType: "module",
    system: "EXACT_SYSTEM_TEXT",
    user: "EXACT_USER_TEXT",
    consent: true,
    configRevision: 0,
    expectedProvider: "gemini",
    expectedModel: "gemini-test",
  }, { fetchImpl });
  assert.equal(result.usage.promptTokens, 123);
  assert.equal(result.usage.outputTokens, 0);
  assert.equal(result.usage.totalTokens, 123);
  assert.equal(JSON.parse(result.text).totalTokens, 123);
  assert.equal(seen.length, 1, "only one provider request is made");
  assert.match(seen[0].url, /gemini-test:countTokens$/);
  assert.doesNotMatch(seen[0].url, /generateContent/);
  const body = JSON.parse(seen[0].body);
  assert.equal(body.generateContentRequest.systemInstruction.parts[0].text, "EXACT_SYSTEM_TEXT");
  assert.equal(body.generateContentRequest.contents[0].parts[0].text, "EXACT_USER_TEXT");
});

test("invalid countTokens responses fail closed without generation", async (t) => {
  withEnv(t, { AI_PROVIDER: "gemini", GEMINI_API_KEY: "g-key", GEMINI_MODEL: "gemini-test" });
  let calls = 0;
  let seenUrl = "";
  const fetchImpl = (async (url: string) => {
    calls += 1;
    seenUrl = String(url);
    return new Response(JSON.stringify({ totalTokens: "123" }), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
  await assert.rejects(
    executeCliAiStage({ ...stage, stageId: "ai:token-count", stageType: "module" }, { fetchImpl }),
    /countTokens|totalTokens/,
    "invalid token count response must fail closed",
  );
  assert.equal(calls, 1);
  assert.match(seenUrl, /countTokens$/);
  assert.doesNotMatch(seenUrl, /generateContent/);
});

test("every supported provider maps a failure safely without leaking the prompt", async (t) => {
  const entries = [
    { provider: "gemini", env: { AI_PROVIDER: "gemini", GEMINI_API_KEY: "g-key" } },
    { provider: "openai", env: { AI_PROVIDER: "openai", OPENAI_API_KEY: "o-key" } },
    { provider: "anthropic", env: { AI_PROVIDER: "anthropic", ANTHROPIC_API_KEY: "a-key" } },
    { provider: "azure-openai", env: { AI_PROVIDER: "azure-openai", AZURE_OPENAI_API_KEY: "az-key", AZURE_OPENAI_ENDPOINT: "https://azure.example.invalid", AZURE_OPENAI_DEPLOYMENT: "dep-test" } },
  ];
  const secretPrompt = "SOURCE_MARKER_SECRET_123";
  for (const entry of entries) {
    withEnv(t, entry.env);
    const fetchImpl = (async () => new Response(JSON.stringify({ error: { message: "quota exceeded for key sk-fake-secret" } }), {
      status: 429, headers: { "content-type": "application/json" },
    })) as unknown as typeof fetch;
    await assert.rejects(
      executeCliAiStage({ ...stage, system: `instructions ${secretPrompt}`, user: `code ${secretPrompt}` }, { fetchImpl }),
      (error: { info?: { errorClass?: string; detail?: string } }) => {
        assert.ok(error.info?.errorClass, `${entry.provider} failure is classified`);
        const text = String(error.info?.detail ?? "");
        assert.ok(!text.includes(secretPrompt), `${entry.provider} error has no prompt text`);
        assert.ok(!text.includes("sk-fake-secret"), `${entry.provider} error has no provider secret`);
        return true;
      },
    );
  }
});

test("countTokens request carries the normalized nested model field", async (t) => {
  withEnv(t, { AI_PROVIDER: "gemini", GEMINI_API_KEY: "g-key", GEMINI_MODEL: "gemini-bare" });
  const seen: Array<{ url: string; body: string }> = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    seen.push({ url: String(url), body: String(init?.body ?? "") });
    return new Response(JSON.stringify({ totalTokens: 7 }), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
  await executeCliAiStage({ ...stage, stageId: "ai:token-count", stageType: "module" }, { fetchImpl });
  assert.equal(seen.length, 1);
  const body = JSON.parse(seen[0].body);
  assert.equal(body.generateContentRequest.model, "models/gemini-bare");
  assert.match(seen[0].url, /gemini-bare:countTokens$/);
});

test("countTokens request does not double-prefix an already-prefixed model", async (t) => {
  withEnv(t, { AI_PROVIDER: "gemini", GEMINI_API_KEY: "g-key", GEMINI_MODEL: "models/gemini-prefixed" });
  const seen: Array<{ body: string }> = [];
  const fetchImpl = (async (_url: string, init?: RequestInit) => {
    seen.push({ body: String(init?.body ?? "") });
    return new Response(JSON.stringify({ totalTokens: 9 }), { status: 200, headers: { "content-type": "application/json" } });
  }) as unknown as typeof fetch;
  await executeCliAiStage({ ...stage, stageId: "ai:token-count", stageType: "module" }, { fetchImpl });
  const body = JSON.parse(seen[0].body);
  assert.equal(body.generateContentRequest.model, "models/gemini-prefixed");
});

test("countTokens Gemini HTTP error fails closed with HTTP status in message", async (t) => {
  withEnv(t, { AI_PROVIDER: "gemini", GEMINI_API_KEY: "g-key", GEMINI_MODEL: "gemini-test" });
  const fetchImpl = (async () => new Response(JSON.stringify({ error: { code: 400, message: "Bad request" } }), {
    status: 400, headers: { "content-type": "application/json" },
  })) as unknown as typeof fetch;
  await assert.rejects(
    executeCliAiStage({ ...stage, stageId: "ai:token-count", stageType: "module" }, { fetchImpl }),
    (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.match(String((error as Error).message), /countTokens failed/);
      assert.match(String((error as Error).message), /HTTP 400/);
      return true;
    },
  );
});
