/* eslint-disable @typescript-eslint/no-explicit-any -- tests use untyped mocks */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAiAnalysis } from "../src/lib/security-tools/ai-analysis.ts";

function repo(): string {
  const dir = mkdtempSync(join(tmpdir(), "codrevia-ai-budget-"));
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "16.0.0" } }));
  writeFileSync(join(dir, "src", "app.js"), "const x = 1;\n");
  return dir;
}

test("budget: input token counting unavailable blocks generation (fail-closed)", async () => {
  const dir = repo();
  try {
    const transport = async () => JSON.stringify({ findings: [], summary: "ok" });
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "test-budget-" + Date.now() + "-" + Math.random().toString(36).slice(2),
      consent: true,
      transport: transport as any,
      maxBatches: 1,
    });
    assert.equal(result.status, "failed");
    assert.match(result.error ?? "", /input token counting is unavailable/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("budget: input budget exceeded blocks generation", async () => {
  const dir = repo();
  try {
    const transport = async () => JSON.stringify({ findings: [], summary: "ok" });
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "test-budget-" + Date.now() + "-" + Math.random().toString(36).slice(2),
      consent: true,
      transport: transport as any,
      maxBatches: 1,
      maxInputTokens: 1,
      countInputTokens: async () => 100,
    });
    assert.equal(result.status, "failed");
    assert.match(result.error ?? "", /input token budget exceeded/);
    assert.equal(result.budget.inputBudgetExhausted, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("budget: no retries or fallback occur", async () => {
  const dir = repo();
  try {
    let calls = 0;
    const transport = async () => {
      calls += 1;
      throw new Error("provider exploded");
    };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "test-budget-" + Date.now() + "-" + Math.random().toString(36).slice(2),
      consent: true,
      transport: transport as any,
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
      countInputTokens: async () => 5,
    });
    assert.equal(calls, 2, "no retries: exactly 2 calls");
    assert.equal(result.status, "failed");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("budget: budget state visible in run diagnostics", async () => {
  const dir = repo();
  try {
    const transport = async (req: any) => {
      if (req.stage === "architecture") return JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] });
      return JSON.stringify({ findings: [], summary: "ok" });
    };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "test-budget-" + Date.now() + "-" + Math.random().toString(36).slice(2),
      consent: true,
      transport: transport as any,
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
      countInputTokens: async () => 5,
    });
    assert.equal(result.budget.maxInputTokens, 12000);
    assert.equal(result.budget.maxOutputTokens, 3000);
    assert.ok(typeof result.budget.inputTokensUsed === "number");
    assert.ok(typeof result.budget.outputTokensUsed === "number");
    assert.ok(typeof result.budget.inputBudgetExhausted === "boolean");
    assert.ok(typeof result.budget.outputBudgetExhausted === "boolean");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
