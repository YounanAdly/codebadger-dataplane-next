// tests/hybrid-ai-guard.test.ts
/**
 * Guards for the privacy and failure contract:
 * - `--offline --ai` is refused outright;
 * - `--ai` without a runtime key never calls a provider and reports it;
 * - the Gemini transport performs exactly one HTTP request (no hidden retry).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runLocalScan } from "../src/lib/security-tools/orchestrator.ts";
import { sendProviderRequest } from "../src/lib/reviewer-core/provider-transport.ts";

function tinyRepo(): string {
  const dir = mkdtempSync(join(tmpdir(), "codrevia-ai-"));
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "src", "a.js"), "const password = 'hunter2hunter2';\n");
  return dir;
}

test("offline plus AI is refused before any work starts", async () => {
  const dir = tinyRepo();
  try {
    await assert.rejects(
      () => runLocalScan({ targetDir: dir, profile: "light", offline: true, ai: true }),
      /offline mode cannot send source code/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AI without a runtime key is reported, not silently skipped", async () => {
  const dir = tinyRepo();
  const previous = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;
  try {
    const withoutConsent = await runLocalScan({ targetDir: dir, profile: "light", ai: true, journalRoot: join(dir, "journal-noconsent") });
    assert.equal(withoutConsent.aiEnabled, true);
    assert.ok(withoutConsent.limitations.some((line) => /without --ai-consent/.test(line)), "transmission must be refused without consent");
    assert.notEqual(withoutConsent.status, "completed");

    const summary = await runLocalScan({ targetDir: dir, profile: "light", ai: true, aiConsent: true, journalRoot: join(dir, "journal") });
    assert.equal(summary.aiEnabled, true);
    assert.equal(summary.offline, false);
    assert.ok(summary.limitations.some((line) => /GEMINI_API_KEY is not set/.test(line)));
    assert.notEqual(summary.status, "completed");
  } finally {
    if (previous !== undefined) process.env.GEMINI_API_KEY = previous;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("gemini transport issues exactly one request and does not retry", async () => {
  let calls = 0;
  const fakeFetch = (async () => {
    calls += 1;
    return new Response(JSON.stringify({ error: { code: 500, message: "boom" } }), { status: 500 });
  }) as unknown as typeof fetch;

  await assert.rejects(() =>
    sendProviderRequest({
      provider: "gemini",
      model: "gemini-3.1-pro-preview",
      system: "sys",
      user: "user",
      phase: "review",
      signal: new AbortController().signal,
      idleTimeoutMs: 1000,
      fetchImpl: fakeFetch,
      streaming: false,
    }),
  );
  assert.equal(calls, 1);
});
