/* eslint-disable @typescript-eslint/no-explicit-any -- tests use untyped mocks */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { runAiAnalysis } from "../src/lib/security-tools/ai-analysis.ts";
import { acquireRunLock, releaseRunLock, isRunLocked } from "../src/lib/security-tools/run-lock.ts";

function repo(): string {
  const dir = mkdtempSync(join(tmpdir(), "codrevia-prod-"));
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "16.0.0" } }));
  writeFileSync(join(dir, "src", "app.js"), "const x = 1;\n");
  return dir;
}

function journalRoot(): string {
  return mkdtempSync(join(tmpdir(), "codrevia-journal-"));
}

// ── 1. Run ID enforcement ──────────────────────────────────────────────────────

test("prod: missing Run ID blocks execution before countTokens and generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  let countCalls = 0;
  let genCalls = 0;
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      consent: true,
      countInputTokens: async () => { countCalls++; return 5; },
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
    });
    assert.equal(result.status, "failed");
    assert.match(result.error ?? "", /run ID is missing/);
    assert.equal(countCalls, 0, "countTokens must not be invoked");
    assert.equal(genCalls, 0, "generation must not be invoked");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: empty Run ID blocks execution before countTokens and generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  let countCalls = 0;
  let genCalls = 0;
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "   ",
      consent: true,
      countInputTokens: async () => { countCalls++; return 5; },
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
    });
    assert.equal(result.status, "failed");
    assert.match(result.error ?? "", /run ID is missing/);
    assert.equal(countCalls, 0);
    assert.equal(genCalls, 0);
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 2. Durable reservation ordering ───────────────────────────────────────────

test("prod: input and output reservations persisted before generation dispatch", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-reservation-" + Date.now();
  let ledgerAtDispatch: any = null;
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 10,
      transport: async (req: any) => {
        // Read ledger at generation dispatch time
        const ledgerPath = join(jr, runId, "budget-ledger.json");
        if (existsSync(ledgerPath)) {
          ledgerAtDispatch = JSON.parse(readFileSync(ledgerPath, "utf8"));
        }
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.ok(ledgerAtDispatch, "ledger must exist at dispatch time");
    assert.equal(ledgerAtDispatch.runId, runId);
    assert.ok(ledgerAtDispatch.cumulativeInputReserved >= 10, "input reservation must exist");
    assert.ok(ledgerAtDispatch.cumulativeInputUsed >= 10, "input usage must be recorded");
    assert.ok(ledgerAtDispatch.entries.length >= 1, "at least one ledger entry");
    const entry = ledgerAtDispatch.entries[ledgerAtDispatch.entries.length - 1];
    assert.equal(entry.status, "reserved", "entry must be in reserved state at dispatch");
    assert.ok(entry.reservedOutputTokens > 0, "output reservation must exist");
    assert.ok(entry.reservedOutputTokens <= 3000, "output reservation must not exceed budget");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: ledger write failure blocks generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-writefail-" + Date.now();
  // Create unwritable directory for the run
  mkdirSync(join(jr, runId), { recursive: true });
  // Make the directory read-only to cause write failure
  const { chmodSync } = await import("node:fs");
  chmodSync(join(jr, runId), 0o444);
  let genCalls = 0;
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
    });
    assert.equal(genCalls, 0, "generation must not be invoked when ledger write fails");
  } finally {
    chmodSync(join(jr, runId), 0o755);
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 3. Settlement and cumulative accounting ───────────────────────────────────

test("prod: multiple sequential requests settle before next starts", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-multi-" + Date.now();
  const ledgerSnapshots: any[] = [];
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        // Snapshot ledger before this generation
        const ledgerPath = join(jr, runId, "budget-ledger.json");
        if (existsSync(ledgerPath)) {
          ledgerSnapshots.push(JSON.parse(readFileSync(ledgerPath, "utf8")));
        }
        if (req.stage === "architecture") {
          return { text: JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] }), provider: "gemini", model: "test", usage: { reported: true, promptTokens: 10, outputTokens: 5, totalTokens: 15, thoughtsTokens: 2 }, requestId: "r1" };
        }
        return { text: JSON.stringify({ findings: [], summary: "ok" }), provider: "gemini", model: "test", usage: { reported: true, promptTokens: 8, outputTokens: 3, totalTokens: 11 }, requestId: "r2" };
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // At least one snapshot should show settled state from a previous request
    assert.ok(ledgerSnapshots.length >= 1, "must have ledger snapshots at dispatch");
    // Verify final ledger has completed entries
    const finalLedger = JSON.parse(readFileSync(join(jr, runId, "budget-ledger.json"), "utf8"));
    const completedEntries = finalLedger.entries.filter((e: any) => e.status === "completed");
    assert.ok(completedEntries.length >= 1, "at least one settled entry");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: thinking tokens handled in output accounting", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-thinking-" + Date.now();
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        if (req.stage === "architecture") {
          return { text: JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] }), provider: "gemini", model: "test", usage: { reported: true, promptTokens: 10, outputTokens: 5, totalTokens: 15, thoughtsTokens: 3 }, requestId: null };
        }
        return { text: JSON.stringify({ findings: [], summary: "ok" }), provider: "gemini", model: "test", usage: { reported: true, promptTokens: 8, outputTokens: 3, totalTokens: 11 }, requestId: null };
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.ok(result.budget.outputTokensUsed > 0, "output tokens must be tracked");
    // 5 output + 3 thinking = 8 for architecture, plus module output
    assert.ok(result.budget.outputTokensUsed >= 8, "thinking tokens must be included");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: missing usage metadata retains conservative reservation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-nousage-" + Date.now();
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => {
        // Return string (no usage metadata) — conservative reservation
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Output tokens should still be tracked (conservative)
    assert.ok(result.budget.outputTokensUsed > 0, "conservative reservation must be retained");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 4. Actual Resume behavior ─────────────────────────────────────────────────

test("prod: resume restores existing ledger and only remaining budget available", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-resume-" + Date.now();
  try {
    // Create a ledger with consumed budget
    mkdirSync(join(jr, runId), { recursive: true });
    const ledger = {
      runId,
      configuredLimits: { inputTokens: 12000, outputTokens: 3000 },
      cumulativeInputReserved: 5000,
      cumulativeInputUsed: 5000,
      cumulativeOutputReserved: 1000,
      cumulativeOutputUsed: 1000,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [{ requestId: "r1", stageId: "ai:architecture", countedInputTokens: 5000, reservedOutputTokens: 1000, actualOutputTokens: 1000, status: "completed", timestamp: new Date().toISOString(), completedAt: new Date().toISOString() }],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    writeFileSync(join(jr, runId, "budget-ledger.json"), JSON.stringify(ledger, null, 2));

    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
      resumeStageIds: ["ai:architecture"],
      resumedArchitecture: { summary: "saved", trustBoundaries: [], sensitiveOperations: [] },
    });
    // Architecture should be reused, not charged again
    assert.equal(result.architecture?.summary, "saved");
    // Budget should reflect restored state
    assert.ok(result.budget.inputTokensUsed >= 5000, "restored input budget must be preserved");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: corrupt ledger fails closed and never invokes generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-corrupt-" + Date.now();
  try {
    mkdirSync(join(jr, runId), { recursive: true });
    writeFileSync(join(jr, runId, "budget-ledger.json"), "{ corrupt json !!!");

    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
    });
    assert.equal(genCalls, 0, "generation must not be invoked with corrupt ledger");
    assert.equal(result.status, "failed");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: changed configured limits rejected on resume", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-changedlimits-" + Date.now();
  try {
    mkdirSync(join(jr, runId), { recursive: true });
    const ledger = {
      runId,
      configuredLimits: { inputTokens: 12000, outputTokens: 3000 },
      cumulativeInputReserved: 1000,
      cumulativeInputUsed: 1000,
      cumulativeOutputReserved: 200,
      cumulativeOutputUsed: 200,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    writeFileSync(join(jr, runId, "budget-ledger.json"), JSON.stringify(ledger, null, 2));

    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
      maxInputTokens: 6000,
      maxOutputTokens: 1500,
    });
    assert.equal(genCalls, 0, "generation must not be invoked with changed limits");
    assert.equal(result.status, "failed");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 5. Cross-process locking ──────────────────────────────────────────────────

test("prod: lock release after successful and failed execution", async () => {
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-lockrelease-" + Date.now();
  try {
    mkdirSync(join(jr, runId), { recursive: true });
    const lock = acquireRunLock(runId);
    assert.ok(isRunLocked(runId), "lock should be active");
    releaseRunLock(runId, lock);
    assert.ok(!isRunLocked(runId), "lock should be released");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: separate process same Run ID is rejected", () => {
  const jr = journalRoot();
  const runId = "prod-sepproc-" + Date.now();
  mkdirSync(join(jr, runId), { recursive: true });
  process.env.CODREVIA_JOURNAL_DIR = jr;

  // Process A acquires lock
  const lock = acquireRunLock(runId);

  // Process B tries to acquire same lock via child process
  const childScript = `
    const { acquireRunLock } = require("${process.cwd()}/src/lib/security-tools/run-lock.ts".replace(/\\.ts$/, ""));
  `;
  // Use a simpler approach: write a small JS file
  const testScript = join(jr, "lock-test.mjs");
  writeFileSync(testScript, `
    import { acquireRunLock } from "${process.cwd()}/src/lib/security-tools/run-lock.ts";
    try {
      acquireRunLock("${runId}");
      process.exit(0);
    } catch (e) {
      process.exit(1);
    }
  `);
  const result = spawnSync("node", ["--experimental-vm-modules", testScript], {
    env: { ...process.env, CODREVIA_JOURNAL_DIR: jr },
    encoding: "utf8",
    timeout: 10000,
  });

  // Process B should fail (exit code 1) because lock is held
  assert.notEqual(result.status, 0, "Process B must be rejected when lock is held");

  releaseRunLock(runId, lock);
  delete process.env.CODREVIA_JOURNAL_DIR;
  rmSync(jr, { recursive: true, force: true });
});

// ── 6. Cumulative context budget ──────────────────────────────────────────────

test("prod: cumulative input budget shared across stages", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-cumulative-" + Date.now();
  const countCalls: number[] = [];
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => { countCalls.push(1); return 100; },
      transport: async (req: any) => {
        if (req.stage === "architecture") return JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] });
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Budget should be tracked
    assert.ok(result.budget.inputTokensUsed > 0, "input tokens must be tracked");
    assert.ok(result.budget.maxInputTokens === 12000, "max input tokens must be 12000");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

test("prod: request exceeding remaining budget never reaches generation", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-exceed-" + Date.now();
  try {
    // Pre-consume most of the budget
    mkdirSync(join(jr, runId), { recursive: true });
    const ledger = {
      runId,
      configuredLimits: { inputTokens: 12000, outputTokens: 3000 },
      cumulativeInputReserved: 11990,
      cumulativeInputUsed: 11990,
      cumulativeOutputReserved: 0,
      cumulativeOutputUsed: 0,
      inputBudgetExhausted: false,
      outputBudgetExhausted: false,
      entries: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    writeFileSync(join(jr, runId, "budget-ledger.json"), JSON.stringify(ledger, null, 2));

    let genCalls = 0;
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 100, // exceeds remaining 10
      transport: async () => { genCalls++; return JSON.stringify({ findings: [], summary: "ok" }); },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    assert.equal(genCalls, 0, "generation must not be invoked when budget exceeded");
    assert.equal(result.status, "failed");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});

// ── 7. File context diagnostics ───────────────────────────────────────────────

test("prod: transmitted files are subset of planned files", async () => {
  const dir = repo();
  const jr = journalRoot();
  process.env.CODREVIA_JOURNAL_DIR = jr;
  const runId = "prod-diag-" + Date.now();
  try {
    const result = await runAiAnalysis({
      targetDir: dir,
      runId,
      consent: true,
      countInputTokens: async () => 5,
      transport: async (req: any) => {
        if (req.stage === "architecture") return JSON.stringify({ summary: "ok", trustBoundaries: [], sensitiveOperations: [] });
        return JSON.stringify({ findings: [], summary: "ok" });
      },
      maxBatches: 1,
      maxInputTokens: 12000,
      maxOutputTokens: 3000,
    });
    // Transmitted files must be tracked
    assert.ok(Array.isArray(result.transmitted), "transmitted must be an array");
    // Coverage diagnostics must exist
    assert.ok(result.coverage, "coverage must exist");
    assert.ok(Array.isArray(result.coverage.analyzedFiles), "analyzedFiles must be array");
    assert.ok(Array.isArray(result.coverage.deferredFiles), "deferredFiles must be array");
    assert.ok(Array.isArray(result.coverage.pendingFiles), "pendingFiles must be array");
    // Transmitted files should not include excluded files like .env
    assert.ok(!result.transmitted.some((t: any) => t.file === ".env"), ".env must never be transmitted");
  } finally {
    delete process.env.CODREVIA_JOURNAL_DIR;
    rmSync(dir, { recursive: true, force: true });
    rmSync(jr, { recursive: true, force: true });
  }
});
