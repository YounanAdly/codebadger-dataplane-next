// tests/provider-request-limits.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { fetchWithRetries } from "../src/lib/reviewer-core/provider-request.ts";

function jsonResponse(status: number, body = "{}"): Response {
  return new Response(body, { status, headers: { "content-type": "application/json" } });
}

test("maxRetries override: planning stops after 1 retry (2 attempts)", async () => {
  let attempts = 0;
  const waits: number[] = [];
  await assert.rejects(
    fetchWithRetries("gemini", async () => {
      attempts++;
      return jsonResponse(503);
    }, {
      phase: "planning",
      maxRetries: 1,
      waitBudgetMs: 15_000,
      wait: async (ms) => waits.push(ms),
    })
  );
  assert.equal(attempts, 2, "initial + one retry");
  assert.ok(waits.every((ms) => ms <= 15_000));
});

test("waitBudgetMs caps cumulative retry waits", async () => {
  let attempts = 0;
  let waited = 0;
  await assert.rejects(
    fetchWithRetries("gemini", async () => {
      attempts++;
      return jsonResponse(503);
    }, {
      maxRetries: 5,
      waitBudgetMs: 5_000, // tiny budget — only the first small wait fits
      wait: async (ms) => { waited += ms; },
    })
  );
  assert.ok(attempts <= 3, `expected few attempts under tiny budget, got ${attempts}`);
  assert.ok(waited <= 5_000 + 1_500, `waited ${waited}ms exceeds budget`);
});

test("default retry behavior unchanged for review phase (5 gemini retries)", async () => {
  let attempts = 0;
  await assert.rejects(
    fetchWithRetries("gemini", async () => {
      attempts++;
      return jsonResponse(500);
    }, { phase: "review", wait: async () => {} })
  );
  assert.equal(attempts, 6, "initial + 5 retries");
});
